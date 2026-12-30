using System.Text.RegularExpressions;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// RFC 8555, section 7.4.2: the formats of the certificate a client asks for
    /// by its Accept header field. <i>"The ACME client MAY request other formats
    /// by including an Accept header field [RFC7231] in its request. For example,
    /// the client could use the media type "application/pkix-cert" [RFC2585] or
    /// "application/pkcs7-mime" [RFC5751] to request the end-entity certificate in
    /// DER format. Server support for alternate formats is OPTIONAL."</i>
    /// </summary>
    /// <remarks>
    /// A server that has no other format may disregard the Accept header field
    /// and send its default, or answer 406 (RFC 9110, section 12.5.1: the origin
    /// server <i>"can either honor the header field by sending a 406 (Not
    /// Acceptable) response or disregard the header field"</i>). What it must not
    /// do is label one format as another, or send a format nobody asked for in
    /// place of the default.
    /// </remarks>
    public partial class FinalizeTests
    {

        #region The formats of the certificate (7.4.2)

        /// <summary>
        /// Section 7.4.2: <i>"The default format of the certificate is
        /// application/pem-certificate-chain (see Section 9)."</i> - what a
        /// request gets that accepts it, by its name as the RFC's example asks,
        /// or by accepting any type; the same chain as a request without Accept.
        /// </summary>
        [TestCase("application/pem-certificate-chain")]
        [TestCase("*/*")]
        [TestCase("application/pkix-cert;q=0.5, application/pem-certificate-chain")]
        [Property("RFC", "8555 §7.4.2, §9.1")]
        [Property("Level", "MUST")]
        public async Task An_Accept_Of_The_Default_Format_Is_The_PEM_Chain(String Accept)
        {

            var account  = await NewAccountAsync();
            var issued   = await Client.IssueAsync(account, Host, Loopback4);
            var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Accept);

            Assert.Multiple(() => {
                AssertStatus(answer, 200);
                Assert.That(answer.MediaType,                    Is.EqualTo("application/pem-certificate-chain"), answer.ToString());
                Assert.That(StrictChain().IsMatch(answer.Text),  Is.True,                                         $"strict PEM of RFC 7468, nothing else: {answer}");
                Assert.That(RawPEM(answer.Text),                 Is.EqualTo(issued.Chain),                        "the chain of a request without Accept");
            });

        }

        /// <summary>
        /// Section 7.4.2: <i>"the client could use the media type
        /// "application/pkix-cert" [RFC2585] or "application/pkcs7-mime" [RFC5751]
        /// to request the end-entity certificate in DER format. Server support
        /// for alternate formats is OPTIONAL."</i> - answered in that format, the
        /// end-entity certificate; or the default, as the default; or 406.
        /// </summary>
        [TestCase("application/pkix-cert")]
        [TestCase("application/pkcs7-mime")]
        [Property("RFC", "8555 §7.4.2; 9110 §12.5.1")]
        [Property("Level", "MAY")]
        public async Task An_Accept_Of_A_DER_Format_Is_The_End_Entity_Certificate_Or_The_Default(String Format)
        {

            var account  = await NewAccountAsync();
            var issued   = await Client.IssueAsync(account, Host, Loopback4);
            var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Format);

            if (answer.Status == 406)
                Assert.Pass($"not acceptable, as RFC 9110 allows: {answer}");

            AssertStatus(answer, 200);

            if (answer.MediaType == "application/pem-certificate-chain")
            {
                Assert.That(RawPEM(answer.Text), Is.EqualTo(issued.Chain), $"the default, as the default: {answer}");
                return;
            }

            Assert.That(answer.MediaType, Is.EqualTo(Format), $"the format asked for, or the default: {answer}");

            if (Format == "application/pkix-cert")
                Assert.That(answer.Body, Is.EqualTo(issued.LeafDER), "the end-entity certificate, DER (RFC 2585)");

            else
                Assert.That(Contains(answer.Body, issued.LeafDER), Is.True, "a PKCS #7 of the end-entity certificate, DER (RFC 5751)");

        }

        /// <summary>
        /// Section 7.4.2: <i>"For formats that can only express a single
        /// certificate, the server SHOULD provide one or more "Link: rel="up""
        /// header fields pointing to an issuer or issuers so that ACME clients can
        /// build a certificate chain"</i>.
        /// </summary>
        [TestCase("application/pkix-cert")]
        [TestCase("application/pkcs7-mime")]
        [Property("RFC", "8555 §7.4.2")]
        [Property("Level", "SHOULD")]
        public async Task A_Single_Certificate_Links_Up_To_Its_Issuer(String Format)
        {

            var account  = await NewAccountAsync();
            var issued   = await Client.IssueAsync(account, Host, Loopback4);
            var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Format);

            if (answer.Status != 200 || answer.MediaType != Format)
                Assert.Pass($"not served as {Format}: {answer}");

            Assert.That(answer.LinksOf("up"), Is.Not.Empty, answer.ToString());

        }

        #endregion

        #region Alternate chains (7.4.2)

        /// <summary>
        /// Section 7.4.2, <i>"The server MAY provide one or more link
        /// relation header fields [RFC8288] with relation "alternate". Each such
        /// field SHOULD express an alternative certificate chain starting with the
        /// same end-entity certificate. This can be used to express paths to
        /// various trust anchors."</i> - an alternate, fetched by POST-as-GET as
        /// the certificate is: a PEM chain of the same end-entity certificate,
        /// and another chain than the default. Was ToDo T-S3, done in PKI `8a0298b`.
        /// </summary>
        /// <remarks>
        /// A CA of one path to one trust anchor has no alternate to give: the
        /// server of these tests is started with a second root, which
        /// cross-signs its sub-CA (<see cref="ACMEServerOptions.AlternateChain"/>).
        /// </remarks>
        [Test]
        [Property("RFC", "8555 §7.4.2")]
        [Property("Level", "MAY")]
        public async Task An_Alternate_Chain_Starts_With_The_Same_Certificate()
        {

            var account     = await NewAccountAsync();
            var issued      = await Client.IssueAsync(account, Host, Loopback4);
            var answer      = await Client.PostAsGetAsync(account, issued.CertificateURL);
            var alternates  = answer.LinksOf("alternate");

            Assert.That(alternates, Is.Not.Empty, $"an alternate chain, to the second root: {answer}");

            foreach (var url in alternates)
            {

                var alternate = await Client.PostAsGetAsync(account, url);

                Assert.Multiple(() => {
                    AssertStatus(alternate, 200);
                    Assert.That(alternate.MediaType,                    Is.EqualTo("application/pem-certificate-chain"), alternate.ToString());
                    Assert.That(StrictChain().IsMatch(alternate.Text),  Is.True,                                         $"strict PEM of RFC 7468: {alternate}");
                    Assert.That(RawPEM(alternate.Text).FirstOrDefault(), Is.EqualTo(issued.LeafDER),                     $"the same end-entity certificate: {url}");
                    Assert.That(RawPEM(alternate.Text),                 Is.Not.EqualTo(issued.Chain),                    $"another chain than the default: {url}");
                });

            }

        }

        /// <summary>
        /// Section 7.4.2: each link of the relation "alternate" <i>"SHOULD express
        /// an alternative certificate chain"</i> - and of an alternate chain, the
        /// chain itself is none: the links of an alternate name other chains,
        /// not the alternate fetched.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.4.2")]
        [Property("Level", "SHOULD")]
        public async Task An_Alternate_Chain_Names_Not_Itself_As_Alternate()
        {

            var account     = await NewAccountAsync();
            var issued      = await Client.IssueAsync(account, Host, Loopback4);
            var answer      = await Client.PostAsGetAsync(account, issued.CertificateURL);
            var alternates  = answer.LinksOf("alternate");

            Assert.That(alternates, Is.Not.Empty, $"an alternate chain, to the second root: {answer}");

            foreach (var url in alternates)
            {

                var alternate = await Client.PostAsGetAsync(account, url);

                AssertStatus(alternate, 200);
                Assert.That(alternate.LinksOf("alternate"), Does.Not.Contain(url), $"the alternate {url} names itself as an alternative: {alternate}");

            }

        }

        #endregion

        #region (private) RawPEM(Text) / Contains(Body, Octets)

        /// <summary>
        /// The certificates of a PEM text, DER, in their order.
        /// </summary>
        private static IReadOnlyList<Byte[]> RawPEM(String Text)

            => [.. Regex.Matches(Text, "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", RegexOptions.Singleline).
                         Select(match => Convert.FromBase64String(Regex.Replace(match.Groups[1].Value, @"\s", "")))];

        /// <summary>
        /// Whether the octets are found in the body.
        /// </summary>
        private static Boolean Contains(Byte[] Body, Byte[] Octets)
            => Body.AsSpan().IndexOf(Octets) >= 0;

        #endregion

    }

}
