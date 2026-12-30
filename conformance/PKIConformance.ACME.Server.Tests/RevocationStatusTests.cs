using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// RFC 8555, section 7.6: <i>"reason (optional, int): One of the revocation
    /// reasonCodes defined in Section 5.3.1 of [RFC5280] to be used when
    /// generating OCSP responses and CRLs. If this field is not set, the server
    /// SHOULD use the unspecified (0) reasonCode value when generating OCSP
    /// responses and CRLs."</i> - a revocation as a relying party sees it: at the
    /// CRL distribution point and the OCSP responder the certificate names (RFC
    /// 5280, sections 4.2.1.13 and 4.2.2.1), not as the server keeps it.
    /// </summary>
    /// <remarks>
    /// A revocation the server keeps and nobody can read revokes nothing: the
    /// certificate goes on being taken. The server is started to name its own
    /// address in what it signs (<see cref="ACMEServerOptions.RevocationAddresses"/>);
    /// the CRL is read by the suite alone, by <see cref="RawCRL"/>, and on the
    /// WSL leg judged by openssl, as is the OCSP response.
    /// Against the PKI alone (<see cref="ServersUnderTest.OfRevocationStatus"/>).
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.OfRevocationStatus))]
    [Property("RFC", "8555 §7.6")]
    public class RevocationStatusTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        protected override ACMEServerOptions Options(UInt16 HTTP01Port)
            => new (HTTP01Port: HTTP01Port, RevocationAddresses: true);

        private String RevokeCertURL
            => Client.Resource("revokeCert");

        private static String Payload(Byte[] Certificate, Int32? Reason = null)

            => Reason is Int32 reason
                   ? RawJson.Object(("certificate", RawJson.Quote(RawBase64Url.Encode(Certificate))), ("reason", reason.ToString()))
                   : RawJson.Object(("certificate", RawJson.Quote(RawBase64Url.Encode(Certificate))));

        private async Task<(RawACMEAccount Account, RawACMEIssued Issued, X509Certificate2 Leaf, X509Certificate2 Issuer)> IssuedAsync()
        {

            var account = await NewAccountAsync();
            var issued  = await Client.IssueAsync(account, Host, Loopback4);

            return (account,
                    issued,
                    X509CertificateLoader.LoadCertificate(issued.Chain[0]),
                    X509CertificateLoader.LoadCertificate(issued.Chain[1]));

        }

        /// <summary>
        /// The CRL at the first distribution point the leaf names, as a relying
        /// party fetches it - and its signature held by the issuer's key.
        /// </summary>
        private async Task<RawCRL> CRLOfAsync(X509Certificate2 Leaf, X509Certificate2 Issuer)
        {

            var points = RawCRL.DistributionPointsOf(Leaf);

            Assert.That(points, Is.Not.Empty, "the certificate names a CRL distribution point");

            var answer = await Client.SendAsync(HttpMethod.Get, points[0], ContentType: null, KeepNonce: false);

            Assert.That(answer.Status, Is.EqualTo(200), $"the CRL at {points[0]}: {answer}");

            var crl    = RawCRL.Parse(answer.Body);

            Assert.That(crl.SignedBy(Issuer), Is.True, "the CRL is signed by the CA that issued the certificate");

            return crl;

        }

        /// <summary>
        /// The DER of the CRL at the first distribution point the leaf names.
        /// </summary>
        private async Task<Byte[]> CRLBytesOfAsync(X509Certificate2 Leaf)
        {
            var answer = await Client.SendAsync(HttpMethod.Get, RawCRL.DistributionPointsOf(Leaf)[0], ContentType: null, KeepNonce: false);
            Assert.That(answer.Status, Is.EqualTo(200), $"the CRL: {answer}");
            return answer.Body;
        }

        /// <summary>
        /// The answer of the OCSP responder the leaf names to a request of its
        /// status, POSTed (RFC 6960, appendix A.1), as openssl judges it.
        /// </summary>
        private async Task<Wsl.Result> OCSPStatusAsync(X509Certificate2 Leaf, X509Certificate2 Issuer)
        {

            var responders = Leaf.Extensions["1.3.6.1.5.5.7.1.1"] is X509Extension aia
                                 ? new X509AuthorityInformationAccessExtension(aia.RawData).EnumerateOcspUris().ToArray()
                                 : [];

            Assert.That(responders, Is.Not.Empty, "the certificate names an OCSP responder");

            var request  = OpenSSL.OCSPRequest(Issuer.ExportCertificatePem() + "\n", Leaf.ExportCertificatePem() + "\n");
            var answer   = await Client.SendAsync(HttpMethod.Post, responders[0], request, ContentType: "application/ocsp-request", KeepNonce: false);

            Assert.That(answer.Status, Is.EqualTo(200), $"the OCSP responder at {responders[0]}: {answer}");

            return OpenSSL.OCSPStatus(answer.Body, Server.IssuingRootPEM, Issuer.ExportCertificatePem() + "\n", Leaf.ExportCertificatePem() + "\n");

        }


        /// <summary>
        /// Revoked by its account as keyCompromise (1), the certificate is in the
        /// CRL it names, for that reason - and was not before.
        /// </summary>
        [Test]
        [Property("Level", "—")]
        public async Task A_Revoked_Certificate_Is_In_The_CRL_It_Names_For_Its_Reason()
        {

            var (account, issued, leaf, issuer) = await IssuedAsync();
            var serial                          = RawCRL.SerialOf(leaf);

            Assert.That((await CRLOfAsync(leaf, issuer)).Entries.Keys, Does.Not.Contain(serial), "not in the CRL before it is revoked");

            AssertStatus(await Client.PostAsync(account, RevokeCertURL, Payload(issued.LeafDER, 1)), 200);

            var crl = await CRLOfAsync(leaf, issuer);

            Assert.That(crl.Entries.Keys, Does.Contain(serial), "in the CRL once revoked");
            Assert.That(crl.Entries[serial], Is.EqualTo(1),     "for keyCompromise (1)");

        }

        /// <summary>
        /// Revoked without a reason: <i>"the server SHOULD use the unspecified (0)
        /// reasonCode value"</i> - in a CRL an entry of no reasonCode at all, as
        /// RFC 5280, section 5.3.1, would have it (<i>"the reason code CRL entry
        /// extension SHOULD be absent instead of using the unspecified (0)
        /// reasonCode value"</i>), or one of 0; no other.
        /// </summary>
        [Test]
        [Property("Level", "SHOULD")]
        public async Task A_Certificate_Revoked_Without_A_Reason_Is_In_The_CRL_As_Unspecified()
        {

            var (account, issued, leaf, issuer) = await IssuedAsync();
            var serial                          = RawCRL.SerialOf(leaf);

            AssertStatus(await Client.PostAsync(account, RevokeCertURL, Payload(issued.LeafDER)), 200);

            var crl = await CRLOfAsync(leaf, issuer);

            Assert.That(crl.Entries.Keys,    Does.Contain(serial),        "in the CRL once revoked");
            Assert.That(crl.Entries[serial], Is.Null.Or.EqualTo(0),       "unspecified: no reasonCode, or 0");

        }

        /// <summary>
        /// Revoked by its own key as superseded (4), the certificate is
        /// <i>"revoked"</i> by the OCSP responder it names, for that reason, in a
        /// response that chains to the root - and was <i>"good"</i> before; and
        /// openssl, checking the CRL it names, refuses it. All judged by openssl.
        /// </summary>
        [Test]
        [Category(TestCategories.Wsl)]
        [Property("Level", "—")]
        public async Task A_Revoked_Certificate_Is_Revoked_By_The_OCSP_Responder_It_Names_And_By_openssl()
        {

            var (_, issued, leaf, issuer) = await IssuedAsync();
            using var key                 = new RawKey(issued.CertificateKey, "ES256");

            var before = await OCSPStatusAsync(leaf, issuer);

            AssertStatus(await Client.PostAsync(key, null, RevokeCertURL, Payload(issued.LeafDER, 4)), 200);

            var after    = await OCSPStatusAsync(leaf, issuer);
            var verified = OpenSSL.Verify(Server.IssuingRootPEM, issued.ChainPEM, await CRLBytesOfAsync(leaf));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(before.StdOut,   Does.Contain("Response verify OK"),  $"{OpenSSL.Version}, before: {before}");
                Assert.That(before.StdOut,   Does.Contain("leaf.pem: good"),      $"good before it is revoked: {before}");
                Assert.That(after.StdOut,    Does.Contain("Response verify OK"),  $"{OpenSSL.Version}, after: {after}");
                Assert.That(after.StdOut,    Does.Contain("leaf.pem: revoked"),   $"revoked once revoked: {after}");
                Assert.That(after.StdOut,    Does.Contain("Reason: superseded"),  $"for superseded (4): {after}");
                Assert.That(verified.StdOut, Does.Contain("certificate revoked"), $"openssl verify -crl_check with the CRL it names: {verified}");
            }

        }

    }

}
