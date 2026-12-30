using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

using PKIConformance.Core.Scripted;

namespace PKIConformance.Core.Servers
{

    /// <summary>
    /// What signs for Hermod's ACME server under test: the bench's CA - a root
    /// and an intermediate of .NET alone, neither Hermod's nor the PKI's - that
    /// keeps what it signed in memory, as long as the bench runs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Its one issuer is called "bench", and it signs "server" and "client"
    /// certificates, as the PKI does: the profiles of the settings are said in
    /// the same words for both servers under test.
    /// </para>
    /// <para>
    /// A restart of the server keeps the issuer: a CA's records outlive a reboot
    /// of the ACME server in front of it.
    /// </para>
    /// </remarks>
    public sealed class BenchACMEIssuer : IACMEIssuer, IDisposable
    {

        #region Data

        /// <summary>The one issuer, as the settings name it.</summary>
        public const String Name = "bench";

        private readonly BenchCA                                   ca;
        private readonly ECDsa                                     issuingKey;
        private readonly TimeProvider                              clock;
        private readonly Boolean                                   alternateChain;
        private readonly ConcurrentDictionary<String, Issued>      issued = new ();

        private sealed record Issued(X509Certificate2 Certificate, String Profile)
        {
            public DateTimeOffset?  RevokedAt  { get; set; }
            public Int32?           Reason     { get; set; }
        }

        #endregion

        #region Properties

        /// <summary>The root everything it signs chains to, PEM.</summary>
        public String RootPEM
            => ca.Root.ExportCertificatePem() + "\n";

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A CA of the bench: a root, and an intermediate that signs.
        /// </summary>
        /// <param name="Clock">The clock what it signs is dated by; the system's where null.</param>
        /// <param name="AlternateChain">Whether what it signs has a second chain, to a second root that cross-signs its intermediate (RFC 8555, section 7.4.2).</param>
        public BenchACMEIssuer(TimeProvider?  Clock           = null,
                               Boolean        AlternateChain  = false)
        {

            this.ca              = BenchCA.Create(Intermediates: 1, Name: "PKIConformance Hermod ACME");
            this.issuingKey      = ECDsa.Create();
            this.issuingKey.ImportFromPem(ca.IssuingKeyPem);
            this.clock           = Clock ?? TimeProvider.System;
            this.alternateChain  = AlternateChain;

        }

        #endregion


        #region IACMEIssuer

        /// <inheritdoc/>
        public Boolean TryCheck(ACMEServerProfile                            Profile,
                                String                                       Where,
                                [NotNullWhen(true)]  out ACMEServerProfile?  Checked,
                                [NotNullWhen(false)] out String?             Error)
        {

            Checked = null;
            Error   = null;

            if (!Profile.Issuer.Equals(Name, StringComparison.OrdinalIgnoreCase))
            {
                Error = $"The \"issuer\" of {Where} is \"{Name}\": the bench has no other CA.";
                return false;
            }

            var profile = Profile.Profile.ToLowerInvariant();

            if (profile is not ("server" or "client"))
            {
                Error = $"The \"profile\" of {Where} is \"server\" or \"client\": ACME makes no CA.";
                return false;
            }

            Checked = Profile with { Issuer = Name, Profile = profile };
            return true;

        }

        /// <inheritdoc/>
        public String? WhyNot(ACMEServerProfile Profile)
            => null;

        /// <inheritdoc/>
        public String InWords(ACMEServerProfile Profile)
            => Profile.Profile + " certificate";

        /// <inheritdoc/>
        public String NameOf(ACMEServerProfile Profile)
            => ca.Issuing.GetNameInfo(X509NameType.SimpleName, false);

        /// <inheritdoc/>
        public Boolean TryIssue(ACMEServerProfile                                Profile,
                                Byte[]                                           CSR,
                                String                                           CommonName,
                                IReadOnlyList<String>                            Names,
                                String                                           SignedFor,
                                [NotNullWhen(true)]  out ACMEIssuedCertificate?  Certificate,
                                [NotNullWhen(false)] out String?                 Error,
                                out Boolean                                      NotSaved)
        {

            Certificate = null;
            Error       = null;
            NotSaved    = false;

            PublicKey key;

            try
            {
                key = CertificateRequest.LoadSigningRequest(CSR, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.SkipSignatureValidation).PublicKey;
            }
            catch (CryptographicException e)
            {
                Error = $"The CSR is none the bench's CA reads: {e.Message}";
                return false;
            }

            // The keys a CA of today signs, as the PKI does: ECDSA of P-256, P-384
            // and P-521, RSA of 2048, 3072 and 4096 bits.
            Boolean signs;

            try
            {
                signs = key.GetECDsaPublicKey() is ECDsa ecdsa ? ecdsa.KeySize is 256 or 384 or 521
                      : key.GetRSAPublicKey()   is RSA   rsa   && rsa.  KeySize is 2048 or 3072 or 4096;
            }
            catch (CryptographicException)
            {
                signs = false;
            }

            if (!signs)
            {
                Error = "The CSR is for a key the bench's CA does not sign: ECDSA of P-256, P-384 or P-521, or RSA of 2048, 3072 or 4096 bits.";
                return false;
            }

            var leaf = Sign(key, CommonName, Names, Profile.Profile, Profile.ValidDays);

            issued[IdOf(leaf)] = new Issued(leaf, Profile.Profile);
            Certificate        = Of(issued[IdOf(leaf)]);
            return true;

        }

        /// <inheritdoc/>
        public ACMEIssuedCertificate? Get(String Id)
            => issued.TryGetValue(Id.ToLowerInvariant(), out var one) ? Of(one) : null;

        /// <inheritdoc/>
        public ACMEIssuedCertificate? BySerialNumber(Byte[] SerialNumber,
                                                     Byte[] AuthorityKeyIdentifier)
        {

            var keyId = ca.Issuing.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifierBytes;

            if (!AuthorityKeyIdentifier.AsSpan().SequenceEqual(keyId.Span))
                return null;

            var wanted = SerialNumber.SkipWhile(b => b == 0).ToArray();

            return issued.Values.FirstOrDefault(one => one.Certificate.SerialNumberBytes.Span.ToArray().SkipWhile(b => b == 0).SequenceEqual(wanted)) is Issued found
                       ? Of(found)
                       : null;

        }

        /// <inheritdoc/>
        public String? ChainPEM(String Id)
            => issued.TryGetValue(Id.ToLowerInvariant(), out var one) ? ca.ChainPem(one.Certificate) : null;

        /// <inheritdoc/>
        public IReadOnlyList<String> AlternateChainsPEM(String Id)
            => alternateChain && issued.TryGetValue(Id.ToLowerInvariant(), out var one)
                   ? [ ca.AlternateChainPem(one.Certificate) ]
                   : [];

        /// <inheritdoc/>
        public Boolean TryRevoke(String                                           Id,
                                 Int32                                            Reason,
                                 String                                           RevokedBy,
                                 [NotNullWhen(true)]  out ACMEIssuedCertificate?  Revoked,
                                 [NotNullWhen(false)] out String?                 Error,
                                 out String?                                      Warning,
                                 out Boolean                                      NotSaved)
        {

            Revoked  = null;
            Error    = null;
            Warning  = null;
            NotSaved = false;

            if (!issued.TryGetValue(Id.ToLowerInvariant(), out var one))
            {
                Error = $"The bench's CA signed no certificate '{Id}'.";
                return false;
            }

            lock (one)
            {

                if (one.RevokedAt is not null)
                {
                    Error = $"The certificate '{Id}' is revoked already.";
                    return false;
                }

                one.RevokedAt = clock.GetUtcNow();
                one.Reason    = Reason;

            }

            Revoked = Of(one);
            return true;

        }

        #endregion

        #region SignOutside(Names)

        /// <summary>
        /// A certificate signed outside ACME, as the CA's operator signs one: a
        /// server certificate of the names, a client certificate where none - and
        /// its private key.
        /// </summary>
        public (X509Certificate2 Certificate, ECDsa Key) SignOutside(params String[] Names)
        {

            var key  = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leaf = Sign(new PublicKey(key), "PKIConformance outside ACME", Names, Names.Length > 0 ? "server" : "client", 30);

            issued[IdOf(leaf)] = new Issued(leaf, Names.Length > 0 ? "server" : "client");

            return (leaf, key);

        }

        #endregion

        #region RevocationOf(Certificate) / CertificateOf(Id)

        /// <summary>
        /// The reason a certificate was revoked for, by its fingerprint: null
        /// where it holds, -1 where it was revoked without one.
        /// </summary>
        public (Boolean Revoked, Int32? Reason) RevocationOf(String Id)
            => issued.TryGetValue(Id.ToLowerInvariant(), out var one)
                   ? (one.RevokedAt is not null, one.Reason)
                   : (false, null);

        /// <summary>
        /// A certificate signed, DER, by its fingerprint - or null.
        /// </summary>
        public Byte[]? CertificateOf(String Id)
            => issued.TryGetValue(Id.ToLowerInvariant(), out var one) ? one.Certificate.RawData : null;

        #endregion

        #region (private) Sign(...) / IdOf(...) / Of(...)

        private X509Certificate2 Sign(PublicKey              Key,
                                      String                 CommonName,
                                      IReadOnlyList<String>  Names,
                                      String                 Profile,
                                      Int32                  ValidDays)
        {

            var request = new CertificateRequest(new X500DistinguishedName($"CN={CommonName}"), Key, HashAlgorithmName.SHA256);

            if (Names.Count > 0)
            {

                var san = new SubjectAlternativeNameBuilder();

                foreach (var name in Names)
                {
                    if (IPAddress.TryParse(name, out var address))
                        san.AddIpAddress(address);
                    else
                        san.AddDnsName(name);
                }

                request.CertificateExtensions.Add(san.Build());

            }

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature |
                                                                        (Key.Oid.Value == "1.2.840.113549.1.1.1" ? X509KeyUsageFlags.KeyEncipherment : 0), true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Profile == "client" ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(Key, false));
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca.Issuing, true, false));

            var serial  = RandomNumberGenerator.GetBytes(16);
            serial[0]   = (Byte) ((serial[0] & 0x7F) | 0x10);

            var now     = clock.GetUtcNow();

            return request.Create(ca.Issuing.SubjectName, X509SignatureGenerator.CreateForECDsa(issuingKey), now.AddMinutes(-5), now.AddDays(ValidDays), serial);

        }

        /// <summary>A certificate's fingerprint, as the server names it: SHA-256, lower-case hex.</summary>
        public static String IdOf(X509Certificate2 Certificate)
            => Certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

        private static ACMEIssuedCertificate Of(Issued One)

            => new (IdOf(One.Certificate),
                    One.Certificate.GetNameInfo(X509NameType.SimpleName, false),
                    [ .. One.Certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().
                                                    SelectMany(san => san.EnumerateDnsNames().
                                                                          Concat(san.EnumerateIPAddresses().Select(address => address.ToString()))) ],
                    One.Certificate.NotBefore.ToUniversalTime(),
                    One.Certificate.NotAfter. ToUniversalTime(),
                    false,
                    One.RevokedAt,
                    One.Profile + " certificate");

        #endregion

        #region Dispose()

        /// <inheritdoc/>
        public void Dispose()
        {

            foreach (var one in issued.Values)
                one.Certificate.Dispose();

            issuingKey.Dispose();
            ca.Dispose();

        }

        #endregion

    }

}
