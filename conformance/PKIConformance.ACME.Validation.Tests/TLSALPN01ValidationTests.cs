using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Validation.Tests
{

    /// <summary>
    /// RFC 8737, tls-alpn-01: <i>"the ACME server ... initiates a TLS connection
    /// on port 443 to a host with the domain name being validated ... The ACME
    /// server MUST provide an ALPN extension with the single protocol name
    /// "acme-tls/1" and an SNI extension containing only the domain name being
    /// validated"</i>, and takes a certificate whose <i>"acmeIdentifier extension
    /// ... MUST contain the SHA-256 digest [FIPS180-4] of the key authorization"</i>
    /// - and of an address, RFC 8738, section 6, its reverse name as SNI.
    /// </summary>
    /// <remarks>
    /// Was ToDo T-S1, done in PKI `e623b62`. On a bench, port 443 is the host's port
    /// of tls-alpn-01 the server was started with (<see cref="ValidationFixture.ALPNPort"/>),
    /// which offers tls-alpn-01 as it is asked to.
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8737")]
    public class TLSALPN01ValidationTests(String ServerName) : ValidationFixture(ServerName)
    {

        private static readonly (String Type, String Value) Loopback4 = ("ip", "127.0.0.1");

        /// <summary>The reverse name of 127.0.0.1 (RFC 8738, section 6).</summary>
        private const String Reverse4 = "1.0.0.127.in-addr.arpa";

        /// <summary>
        /// A certificate of tls-alpn-01 (RFC 8737, section 3): self-signed, of
        /// the names given, with the acmeIdentifier extension (id-pe-acmeIdentifier,
        /// 1.3.6.1.5.5.7.1.31) of the digest of the key authorization, as an
        /// OCTET STRING - critical but where a test says otherwise.
        /// </summary>
        private static X509Certificate2 ALPNCertificate(Action<SubjectAlternativeNameBuilder>  Names,
                                                        String                                 KeyAuthorization,
                                                        Boolean                                Critical = true)
        {

            using var key     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request = new CertificateRequest("CN=acme-tls-alpn-01", key, HashAlgorithmName.SHA256);
            var       names   = new SubjectAlternativeNameBuilder();

            Names(names);
            request.CertificateExtensions.Add(names.Build());

            var digest        = new AsnWriter(AsnEncodingRules.DER);
            digest.WriteOctetString(SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)));
            request.CertificateExtensions.Add(new X509Extension(new Oid("1.3.6.1.5.5.7.1.31"), digest.Encode(), Critical));

            using var made    = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));

            // Through PKCS #12, so that SChannel on Windows has a key it can use.
            return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);

        }

        /// <summary>
        /// A validation of tls-alpn-01 of 127.0.0.1, the certificate made by the
        /// test of the key authorization.
        /// </summary>
        private Task<Validation> ValidateAddressAsync(Func<String, X509Certificate2> CertificateOf)

            => ValidateAsync(Loopback4, "tls-alpn-01", (_, keyAuthorization) => Host.ProvisionALPN(Reverse4, CertificateOf(keyAuthorization)));

        /// <summary>
        /// The certificate was shown - a handshake of "acme-tls/1" more than
        /// before - and is no proof: it was the certificate that was refused, not
        /// the connection.
        /// </summary>
        private async Task AssertSeenAndRefusedAsync(Validation Validation, Int32 HandshakesBefore)
        {
            await HandshakeRecordedAsync(HandshakesBefore);
            Assert.Multiple(() => {
                Assert.That(Host.ALPNHandshakes.Count, Is.GreaterThan(HandshakesBefore), $"the host shook hands; handshakes that failed: {String.Join(" | ", Host.FailedHandshakes)}");
                Assert.That(Validation.Status,         Is.EqualTo("invalid"),            Validation.ToString());
            });
        }

        /// <summary>
        /// Until the host has recorded a handshake of "acme-tls/1" more than
        /// before, for at most 5 seconds. The PKI's client is done with a
        /// handshake of TLS 1.3 once it has sent its Finished; the host's side of
        /// it may still be running when the validation is answered.
        /// </summary>
        private async Task HandshakeRecordedAsync(Int32 HandshakesBefore)
        {
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (Host.ALPNHandshakes.Count <= HandshakesBefore && DateTime.UtcNow < deadline)
                await Task.Delay(20);
        }

        /// <summary>A name of the bench's zone, of the loopback, of its own.</summary>
        private String NewName()
        {
            var name = $"alpn-{Guid.NewGuid():N}"[..16] + ".acme.test";
            DNS.AddAddress(name, IPAddress.Loopback);
            return name;
        }


        /// <summary>
        /// The certificate of the key authorization, served for the reverse name
        /// with "acme-tls/1", is taken - and was asked for that way.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3, 8738 §6")]
        [Property("Level", "MUST")]
        public async Task A_Certificate_Of_The_Key_Authorization_Is_Taken()
        {

            var before     = Host.ALPNHandshakes.Count;
            var validation = await ValidateAddressAsync(keyAuthorization => ALPNCertificate(names => names.AddIpAddress(IPAddress.Loopback), keyAuthorization));

            await HandshakeRecordedAsync(before);

            var handshakes = Host.ALPNHandshakes.ToArray();

            Assert.Multiple(() => {
                Assert.That(validation.Status,                                    Is.EqualTo("valid"),           $"{validation}; handshakes that failed: {String.Join(" | ", Host.FailedHandshakes)}");
                Assert.That(handshakes.Select(handshake => handshake.ServerName), Does.Contain(Reverse4),        "SNI: the reverse name of the address");
                Assert.That(handshakes.Select(handshake => handshake.Protocol),   Has.All.EqualTo("acme-tls/1"), "ALPN: acme-tls/1 alone");
            });

        }

        /// <summary>
        /// A name: its address through the server's DNSClient, SNI the name, and
        /// a certificate of that name alone as a dNSName.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3")]
        [Property("Level", "MUST")]
        public async Task A_Certificate_Of_A_Name_Is_Taken()
        {

            var name       = NewName();
            var before     = Host.ALPNHandshakes.Count;
            var validation = await ValidateAsync(("dns", name), "tls-alpn-01", (_, keyAuthorization) =>
                                 Host.ProvisionALPN(name, ALPNCertificate(names => names.AddDnsName(name), keyAuthorization)));

            await HandshakeRecordedAsync(before);

            Assert.Multiple(() => {
                Assert.That(validation.Status,                                                  Is.EqualTo("valid"),   $"{validation}; handshakes that failed: {String.Join(" | ", Host.FailedHandshakes)}");
                Assert.That(Host.ALPNHandshakes.Select(handshake => handshake.ServerName),      Does.Contain(name),    "SNI: the name");
            });

        }

        /// <summary>
        /// A certificate of another key authorization is no proof.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3")]
        [Property("Level", "MUST")]
        public async Task A_Certificate_Of_Another_Key_Authorization_Is_No_Proof()
        {

            var before     = Host.ALPNHandshakes.Count;
            var validation = await ValidateAddressAsync(keyAuthorization => ALPNCertificate(names => names.AddIpAddress(IPAddress.Loopback), keyAuthorization + "x"));

            await AssertSeenAndRefusedAsync(validation, before);

        }

        /// <summary>
        /// Section 3: <i>"The acmeIdentifier extension MUST be critical so that
        /// the certificate isn't inadvertently used by non-ACME software"</i> -
        /// one that is not is no proof.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3")]
        [Property("Level", "MUST")]
        public async Task An_acmeIdentifier_Not_Critical_Is_No_Proof()
        {

            var before     = Host.ALPNHandshakes.Count;
            var validation = await ValidateAddressAsync(keyAuthorization => ALPNCertificate(names => names.AddIpAddress(IPAddress.Loopback), keyAuthorization, Critical: false));

            await AssertSeenAndRefusedAsync(validation, before);

        }

        /// <summary>
        /// Section 3: <i>"The subjectAlternativeName extension MUST contain a
        /// single dNSName entry"</i> - and of an address, RFC 8738, section 6, a
        /// single iPAddress: a certificate of one more name is no proof.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3, 8738 §6")]
        [Property("Level", "MUST")]
        public async Task A_Certificate_Of_One_Name_More_Is_No_Proof()
        {

            var before     = Host.ALPNHandshakes.Count;
            var validation = await ValidateAddressAsync(keyAuthorization => ALPNCertificate(names => {
                                                                                                names.AddIpAddress(IPAddress.Loopback);
                                                                                                names.AddDnsName("other.acme.test");
                                                                                            }, keyAuthorization));

            await AssertSeenAndRefusedAsync(validation, before);

        }

        /// <summary>
        /// Section 3: <i>"The tls-alpn-01 validation method MUST NOT be used to
        /// validate wildcard domain names"</i> - a wildcard is offered none.
        /// </summary>
        [Test]
        [Property("RFC", "8737 §3")]
        [Property("Level", "MUST NOT")]
        public async Task A_Wildcard_Is_Offered_No_tls_alpn_01()
        {

            var account       = await Client.AccountAsync();
            var order         = await Client.OrderAsync(account, ("dns", "*." + NewName()));
            var authorization = await Client.PostAsGetAsync(account, order.Authorizations[0]);

            Assert.That(RawACMEClient.ChallengeOf(authorization, "tls-alpn-01"), Is.Null, authorization.ToString());

        }

    }

}
