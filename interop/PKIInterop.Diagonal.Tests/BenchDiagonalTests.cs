using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Peers;

namespace PKIInterop.Diagonal.Tests
{

    /// <summary>
    /// The bench of the diagonal, tested before it judges anything: the judge of
    /// the server's answers (<see cref="WireForm.JudgeAnswers"/>) finds nothing
    /// in a recording as RFC 8555 has it, and each thing wrong where it is; the
    /// suite's reading of a CRL (<see cref="RawCRL"/>) reads what .NET wrote.
    /// </summary>
    /// <remarks>
    /// Nothing here is Hermod's or the PKI's: the recordings are written by
    /// hand, the CRLs by .NET's CertificateRevocationListBuilder.
    /// </remarks>
    public sealed class BenchDiagonalTests
    {

        /// <summary>The test's line of the interop matrix, into its output: the bench, counted apart.</summary>
        [SetUp]
        public void DeclareCell()
            => InteropMatrix.Declare(InteropCells.Bench, "bench of the diagonal", Revisions.Hermod);

        #region A recording as RFC 8555 has it

        private const String Base  = "https://acme.test/acme";
        private const String Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

        private static IReadOnlyDictionary<String, String> Headers(params (String Name, String Value)[] Headers)
            => Headers.ToDictionary(header => header.Name, header => header.Value, StringComparer.OrdinalIgnoreCase);

        private static HTTPExchange Exchange(Int32 Number, String Method, String URL, Int32 Status, IReadOnlyDictionary<String, String> Headers, String Body = "", String? Accept = null)

            => new (Number, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, Method, new Uri(URL), Method == "POST" ? "application/jose+json" : null, Accept, "", Status, Headers, Body);

        private static String Order(String Status = "pending", String Identifier = "www.acme.test", String Expires = "\"expires\": \"2026-12-12T00:00:00Z\",", String Extra = "")

            => $$"""{ "status": "{{Status}}", {{Expires}} "identifiers": [ { "type": "dns", "value": "{{Identifier}}" } ], "authorizations": [ "{{Base}}/authz/1" ], "finalize": "{{Base}}/order/1/finalize"{{Extra}} }""";

        private static String Authorization(String Identifier = "www.acme.test", String Wildcard = "", String Token = Token)

            => $$"""{ "status": "pending", "identifier": { "type": "dns", "value": "{{Identifier}}" }, {{Wildcard}} "challenges": [ { "type": "http-01", "url": "{{Base}}/chall/1", "status": "pending", "token": "{{Token}}" } ] }""";

        /// <summary>A recording of an order, as RFC 8555 has it - and spoiled at one place by the given change.</summary>
        private static List<HTTPExchange> Recording(Func<List<HTTPExchange>, List<HTTPExchange>>? Spoil = null)
        {

            var exchanges = new List<HTTPExchange> {
                Exchange(1, "GET",  $"{Base}/directory",   200, Headers(("Content-Type", "application/json")),
                         $$"""{ "newNonce": "{{Base}}/new-nonce", "newAccount": "{{Base}}/new-account", "newOrder": "{{Base}}/new-order", "revokeCert": "{{Base}}/revoke-cert" }"""),
                Exchange(2, "HEAD", $"{Base}/new-nonce",   200, Headers(("Replay-Nonce", "bm9uY2UtMQ"), ("Cache-Control", "no-store"))),
                Exchange(3, "POST", $"{Base}/new-account", 201, Headers(("Content-Type", "application/json"), ("Replay-Nonce", "bm9uY2UtMg"), ("Location", $"{Base}/acct/1")),
                         """{ "status": "valid" }"""),
                Exchange(4, "POST", $"{Base}/new-order",   201, Headers(("Content-Type", "application/json"), ("Replay-Nonce", "bm9uY2UtMw"), ("Location", $"{Base}/order/1")),
                         Order()),
                Exchange(5, "POST", $"{Base}/authz/1",     200, Headers(("Content-Type", "application/json"), ("Replay-Nonce", "bm9uY2UtNA")),
                         Authorization()),
                Exchange(6, "POST", $"{Base}/order/1",     200, Headers(("Content-Type", "application/json"), ("Replay-Nonce", "bm9uY2UtNQ")),
                         Order("valid", Extra: $", \"certificate\": \"{Base}/cert/1\"")),
                Exchange(7, "POST", $"{Base}/cert/1",      200, Headers(("Content-Type", "application/pem-certificate-chain"), ("Replay-Nonce", "bm9uY2UtNg")),
                         "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n", Accept: "application/pem-certificate-chain"),
                Exchange(8, "POST", $"{Base}/new-order",   400, Headers(("Content-Type", "application/problem+json"), ("Replay-Nonce", "bm9uY2UtNw")),
                         """{ "type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "no" }""")
            };

            return Spoil is null ? exchanges : Spoil(exchanges);

        }

        private static List<HTTPExchange> Replace(List<HTTPExchange> Exchanges, Int32 Number, Func<HTTPExchange, HTTPExchange> Change)
            => [ .. Exchanges.Select(exchange => exchange.Number == Number ? Change(exchange) : exchange) ];

        private static IReadOnlyDictionary<String, String> Without(HTTPExchange Exchange, String Header)
            => Exchange.ResponseHeaders.Where(header => !String.Equals(header.Key, Header, StringComparison.OrdinalIgnoreCase)).ToDictionary(header => header.Key, header => header.Value, StringComparer.OrdinalIgnoreCase);

        private static IReadOnlyDictionary<String, String> With(HTTPExchange Exchange, String Header, String Value)
            => new Dictionary<String, String>(Without(Exchange, Header), StringComparer.OrdinalIgnoreCase) { [Header] = Value };

        #endregion


        #region The judge of the answers

        [Test]
        public void A_Recording_As_RFC_8555_Has_It_Is_Not_Faulted()
        {
            var wrong = WireForm.JudgeAnswers(Recording());
            Assert.That(wrong, Is.Empty, String.Join("\n", wrong));
        }

        private static readonly Object[] Spoiled = [

            new Object[] { "a successful POST without a nonce",        "#3 ", "without a Replay-Nonce (RFC 8555, section 6.5: MUST)",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 3, e => e with { ResponseHeaders = Without(e, "Replay-Nonce") })) },
            new Object[] { "an error POST without a nonce",             "#8 ", "(RFC 8555, section 6.5: SHOULD)",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 8, e => e with { ResponseHeaders = Without(e, "Replay-Nonce") })) },
            new Object[] { "a nonce of base64 with padding",            "#3 ", "no base64url without padding",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 3, e => e with { ResponseHeaders = With(e, "Replay-Nonce", "bm9uY2U=") })) },
            new Object[] { "a nonce handed out twice",                  "#4 ", "the Replay-Nonce of #3 handed out again",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseHeaders = With(e, "Replay-Nonce", "bm9uY2UtMg") })) },
            new Object[] { "newNonce that may be cached",               "#2 ", "Cache-Control: no-store",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 2, e => e with { ResponseHeaders = Without(e, "Cache-Control") })) },
            new Object[] { "a 500",                                     "#8 ", "the server failed",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 8, e => e with { Status = 500, ResponseBody = """{ "type": "urn:ietf:params:acme:error:serverInternal" }""" })) },
            new Object[] { "an error that is no problem document",      "#8 ", "not as a problem document",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 8, e => e with { ResponseHeaders = With(e, "Content-Type", "application/json") })) },
            new Object[] { "a problem of another namespace",            "#8 ", "none of ACME's namespace",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 8, e => e with { ResponseBody = """{ "type": "about:blank" }""" })) },
            new Object[] { "newAccount without a Location",             "#3 ", "without the account's Location",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 3, e => e with { ResponseHeaders = Without(e, "Location") })) },
            new Object[] { "newOrder answered 200",                     "#4 ", "newOrder answered 200, not 201",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { Status = 200 })) },
            new Object[] { "newOrder without a Location",               "#4 ", "without the order's Location",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseHeaders = Without(e, "Location") })) },
            new Object[] { "an order of an unknown status",             "#4 ", "an order of the status \"waiting\"",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseBody = Order("waiting") })) },
            new Object[] { "a pending order without expires",           "#4 ", "without \"expires\"",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseBody = Order(Expires: "") })) },
            new Object[] { "an order without authorizations",           "#4 ", "an order without \"authorizations\"",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseBody = Order().Replace($"\"authorizations\": [ \"{Base}/authz/1\" ],", "") })) },
            new Object[] { "an authorization of a wildcard as it is",   "#5 ", "the \"*.\" kept",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 5, e => e with { ResponseBody = Authorization("*.acme.test") })) },
            new Object[] { "the base of a wildcard without wildcard",   "#4:", "with \"wildcard\": true",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(Replace(r, 4, e => e with { ResponseBody = Order(Identifier: "*.acme.test") }), 5, e => e with { ResponseBody = Authorization("acme.test") })) },
            new Object[] { "a token of 64 bits",                        "#5 ", "fewer than 128",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 5, e => e with { ResponseBody = Authorization(Token: "AAAAAAAAAAA") })) },
            new Object[] { "a token of base64 with padding",            "#5 ", "no base64url without padding",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 5, e => e with { ResponseBody = Authorization(Token: Token[..40] + "==") })) },
            new Object[] { "a certificate as JSON",                     "#7 ", "answered as 'application/json'",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 7, e => e with { ResponseHeaders = With(e, "Content-Type", "application/json") })) },
            new Object[] { "an order as text",                          "#4 ", "not application/json",
                           (Func<List<HTTPExchange>, List<HTTPExchange>>) (r => Replace(r, 4, e => e with { ResponseHeaders = With(e, "Content-Type", "text/json") })) }

        ];

        private static IEnumerable<TestCaseData> SpoiledCases
            => Spoiled.Cast<Object[]>().Select(arguments => new TestCaseData(arguments).SetArgDisplayNames((String) arguments[0]));

        [TestCaseSource(nameof(SpoiledCases))]
        public void A_Spoiled_Answer_Is_Faulted_Where_It_Is(String What, String Where, String Says, Func<List<HTTPExchange>, List<HTTPExchange>> Spoil)
        {

            var wrong = WireForm.JudgeAnswers(Recording(Spoil));

            Assert.That(wrong, Has.Some.StartsWith(Where).And.Contains(Says), $"{What}:\n{String.Join("\n", wrong)}");

        }

        #endregion


        #region The reading of a CRL

        [TestCase("EC")]
        [TestCase("RSA")]
        public void A_CRL_Of_DotNET_Is_Read_Entry_By_Entry_And_Its_Signature_Holds(String Kind)
        {

            using var ec      = Kind == "EC"  ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
            using var rsa     = Kind == "RSA" ? RSA.Create(2048) : null;
            using var other   = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request       = ec is not null
                                    ? new CertificateRequest("CN=Bench CA", ec, HashAlgorithmName.SHA256)
                                    : new CertificateRequest("CN=Bench CA", rsa!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            using var ca      = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            using var stranger = new CertificateRequest("CN=Stranger", other, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            var builder       = new CertificateRevocationListBuilder();
            builder.AddEntry([ 0x01, 0x23 ],       DateTimeOffset.UtcNow, X509RevocationReason.Superseded);
            builder.AddEntry([ 0x00, 0xFF, 0x10 ], DateTimeOffset.UtcNow, X509RevocationReason.KeyCompromise);
            builder.AddEntry([ 0x42 ],             DateTimeOffset.UtcNow);

            var der           = builder.Build(ca, BigInteger.One, DateTimeOffset.UtcNow.AddDays(7), HashAlgorithmName.SHA256, Kind == "RSA" ? RSASignaturePadding.Pkcs1 : null);
            var crl           = RawCRL.Parse(der);

            der[^5] ^= 0x01;

            using (Assert.EnterMultipleScope())
            {
                Assert.That(crl.Entries,                     Is.EquivalentTo(new Dictionary<String, Int32?> { ["123"] = 4, ["FF10"] = 1, ["42"] = null }));
                Assert.That(crl.SignedBy(ca),                Is.True,  "by the key of its issuer");
                Assert.That(crl.SignedBy(stranger),          Is.False, "by no other");
                Assert.That(RawCRL.Parse(der).SignedBy(ca),  Is.False, "nor when its signature is spoiled");
            }

        }

        #endregion

    }

}
