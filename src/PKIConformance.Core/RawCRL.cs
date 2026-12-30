using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PKIConformance.Core
{

    /// <summary>
    /// A certificate revocation list read by the suite alone (RFC 5280, section
    /// 5): its entries, by serial number and reason, and whether its signature
    /// holds by the key of its issuer - neither Hermod's nor the PKI's reading,
    /// and no openssl, so that it judges on every leg.
    /// </summary>
    public sealed class RawCRL
    {

        #region Properties

        /// <summary>The revoked serial numbers, in upper-case hex without leading zeros, and the reason code of each (RFC 5280, section 5.3.1), where it has one.</summary>
        public IReadOnlyDictionary<String, Int32?>  Entries          { get; }

        /// <summary>The DER of tbsCertList, what the signature is over.</summary>
        public Byte[]                               ToBeSigned       { get; }

        /// <summary>The OID of signatureAlgorithm.</summary>
        public String                               SignatureAlgorithm { get; }

        /// <summary>The octets of signatureValue.</summary>
        public Byte[]                               Signature        { get; }

        #endregion

        private RawCRL(IReadOnlyDictionary<String, Int32?> Entries, Byte[] ToBeSigned, String SignatureAlgorithm, Byte[] Signature)
        {
            this.Entries            = Entries;
            this.ToBeSigned         = ToBeSigned;
            this.SignatureAlgorithm = SignatureAlgorithm;
            this.Signature          = Signature;
        }


        #region Parse(DER)

        /// <summary>
        /// A CRL of its DER (RFC 5280, section 5.1).
        /// </summary>
        public static RawCRL Parse(Byte[] DER)
        {

            var list      = new AsnReader(DER, AsnEncodingRules.DER).ReadSequence();
            var tbsBytes  = list.ReadEncodedValue().ToArray();
            var algorithm = list.ReadSequence().ReadObjectIdentifier();
            var signature = list.ReadBitString(out _);

            var tbs       = new AsnReader(tbsBytes, AsnEncodingRules.DER).ReadSequence();

            if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
                tbs.ReadInteger();                                    // version

            tbs.ReadSequence();                                       // signature
            tbs.ReadSequence();                                       // issuer
            ReadTime(tbs);                                            // thisUpdate

            if (tbs.HasData && IsTime(tbs.PeekTag()))
                ReadTime(tbs);                                        // nextUpdate

            var entries   = new Dictionary<String, Int32?>(StringComparer.Ordinal);

            if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
            {

                var revoked = tbs.ReadSequence();

                while (revoked.HasData)
                {

                    var entry  = revoked.ReadSequence();
                    var serial = Hex(entry.ReadIntegerBytes().ToArray());
                    ReadTime(entry);

                    Int32? reason = null;

                    if (entry.HasData)
                    {

                        var extensions = entry.ReadSequence();

                        while (extensions.HasData)
                        {

                            var extension = extensions.ReadSequence();
                            var oid       = extension.ReadObjectIdentifier();

                            if (extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
                                extension.ReadBoolean();

                            var value     = extension.ReadOctetString();

                            if (oid == "2.5.29.21")
                                reason = (Int32) new AsnReader(value, AsnEncodingRules.DER).ReadEnumeratedValue<ReasonCode>();

                        }

                    }

                    entries[serial] = reason;

                }

            }

            return new RawCRL(entries, tbsBytes, algorithm, signature);

        }

        private enum ReasonCode
        {
            Unspecified, KeyCompromise, CACompromise, AffiliationChanged, Superseded, CessationOfOperation,
            CertificateHold, Unused7, RemoveFromCRL, PrivilegeWithdrawn, AACompromise
        }

        private static Boolean IsTime(Asn1Tag Tag)

            => Tag.HasSameClassAndValue(Asn1Tag.UtcTime) ||
               Tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

        private static void ReadTime(AsnReader Reader)
        {
            if (Reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime))
                Reader.ReadUtcTime();
            else
                Reader.ReadGeneralizedTime();
        }

        #endregion

        #region Hex(Serial) / SerialOf(Certificate)

        /// <summary>A serial number in upper-case hex, without leading zeros.</summary>
        public static String Hex(Byte[] Serial)

            => Convert.ToHexString(Serial).TrimStart('0') is { Length: > 0 } hex ? hex : "0";

        /// <summary>The serial number of a certificate, as <see cref="Entries"/> has it.</summary>
        public static String SerialOf(X509Certificate2 Certificate)
            => Hex(Certificate.SerialNumberBytes.ToArray());

        #endregion

        #region DistributionPointsOf(Certificate)

        /// <summary>
        /// The addresses of the CRL distribution points a certificate names (RFC
        /// 5280, section 4.2.1.13): each uniformResourceIdentifier of the
        /// fullName of a distribution point - none where it has no such
        /// extension.
        /// </summary>
        public static IReadOnlyList<String> DistributionPointsOf(X509Certificate2 Certificate)
        {

            var extension = Certificate.Extensions["2.5.29.31"];

            if (extension is null)
                return [];

            var addresses = new List<String>();
            var points    = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();

            while (points.HasData)
            {

                var point = points.ReadSequence();

                // distributionPoint [0] DistributionPointName: fullName [0] GeneralNames.
                if (!point.HasData || !point.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                    continue;

                var name = point.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));

                if (!name.HasData || !name.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                    continue;

                var fullName = name.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));

                while (fullName.HasData)
                {
                    // uniformResourceIdentifier [6] IA5String.
                    if (fullName.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 6)))
                        addresses.Add(fullName.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6)));
                    else
                        fullName.ReadEncodedValue();
                }

            }

            return addresses;

        }

        #endregion

        #region SignedBy(Issuer)

        /// <summary>
        /// Whether the signature holds by the issuer's key: ECDSA with SHA-256,
        /// -384 or -512 (RFC 5758, section 3.2), or RSA with PKCS #1 v1.5 (RFC
        /// 4055).
        /// </summary>
        public Boolean SignedBy(X509Certificate2 Issuer)
        {

            var hash = SignatureAlgorithm switch {
                           "1.2.840.10045.4.3.2" or "1.2.840.113549.1.1.11" => HashAlgorithmName.SHA256,
                           "1.2.840.10045.4.3.3" or "1.2.840.113549.1.1.12" => HashAlgorithmName.SHA384,
                           "1.2.840.10045.4.3.4" or "1.2.840.113549.1.1.13" => HashAlgorithmName.SHA512,
                           _ => throw new NotSupportedException($"A signature algorithm of a CRL the suite does not read: {SignatureAlgorithm}")
                       };

            using var ec  = Issuer.GetECDsaPublicKey();

            if (ec is not null)
                return ec.VerifyData(ToBeSigned, Signature, hash, DSASignatureFormat.Rfc3279DerSequence);

            using var rsa = Issuer.GetRSAPublicKey();

            return rsa is not null && rsa.VerifyData(ToBeSigned, Signature, hash, RSASignaturePadding.Pkcs1);

        }

        #endregion

    }

}
