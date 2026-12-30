using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// RFC 8555, section 6.2: <i>"An ACME server MUST implement the "ES256"
    /// signature algorithm [RFC7518] and SHOULD implement the "EdDSA" signature
    /// algorithm using the "Ed25519" variant (indicated by "crv") [RFC8037]."</i>
    /// </summary>
    /// <remarks>
    /// ToDo T-S9, done: account keys of Ed25519 - a JWK of the type
    /// "OKP" (RFC 8037, section 2), signed by the suite's own
    /// <see cref="RawEd25519Key"/>, as .NET has no Ed25519 - their trackers
    /// tests now. And what holds whether a server implements it or not: a
    /// signature of Ed25519 that does not hold opens no account.
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §6.2")]
    public class EdDSATests(String ServerName) : ACMEServerFixture(ServerName)
    {

        private const String Agreed = """{"termsOfServiceAgreed":true}""";

        private String NewAccountURL
            => Client.Resource("newAccount");

        /// <summary>
        /// T-S9: "EdDSA" is among the algorithms the server names in a
        /// refusal of badSignatureAlgorithm.
        /// </summary>
        [Test]
        [Property("Level", "SHOULD")]
        [Property("ToDo", "T-S9")]
        public async Task EdDSA_Is_Among_The_Algorithms_It_Names()
        {

            using var probe = RawKey.Generate("ES256");
            var refusal     = await Client.PostAsync(probe, null, NewAccountURL, Agreed, Header: header => header.SetString("alg", "none"));

            Assert.That(refusal.StringsOf("algorithms"), Does.Contain("EdDSA"), refusal.ToString());

        }

        /// <summary>
        /// T-S9: a key of Ed25519, by its "jwk", opens an account.
        /// </summary>
        [Test]
        [Property("Level", "SHOULD")]
        [Property("ToDo", "T-S9")]
        public async Task An_Ed25519_Key_Opens_An_Account()
        {

            using var key         = RawKey.Generate("EdDSA");
            var (account, answer) = await Client.NewAccountAsync(key);

            Assert.That(account, Is.Not.Null, answer.ToString());
            AssertStatus(answer, 201);

        }

        /// <summary>
        /// T-S9: the account of a key of Ed25519, by its "kid", places an
        /// order - the key is the account's, not only taken once.
        /// </summary>
        [Test]
        [Property("Level", "SHOULD")]
        [Property("ToDo", "T-S9")]
        public async Task The_Account_Of_An_Ed25519_Key_Places_An_Order()
        {

            using var key         = RawKey.Generate("EdDSA");
            var (account, answer) = await Client.NewAccountAsync(key);

            Assert.That(account, Is.Not.Null, answer.ToString());

            var order = await Client.PostAsync(account!, Client.Resource("newOrder"),
                                               RawJson.Object(("identifiers", $$"""[{"type":"ip","value":"{{Loopback4.Value}}"}]""")));

            AssertStatus(order, 201);

        }

        /// <summary>
        /// <i>"the server MUST verify the JWS"</i> (section 6.2) - of Ed25519 as of
        /// any algorithm: a request whose "jwk" is one key of Ed25519 and whose
        /// signature is another's opens no account, whether the server
        /// implements EdDSA or refuses it.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task An_Ed25519_Signature_That_Does_Not_Hold_Opens_No_Account()
        {

            using var key   = RawKey.Generate("EdDSA");
            using var other = RawKey.Generate("EdDSA");

            var answer      = await Client.PostAsync(key, null, NewAccountURL, Agreed, SignWith: other);

            AssertRefused(answer);

        }

        /// <summary>
        /// A signature of Ed25519 is 64 octets (RFC 8032, section 5.1.6), and one
        /// of another length does not hold (section 5.1.7): not the key's own
        /// signature cut short by an octet, nor the key's own with an octet after
        /// it - which a verifier that reads the first 64 alone would take.
        /// Whether the server implements EdDSA or refuses it, no account is opened.
        /// </summary>
        [TestCase("cut short")]
        [TestCase("one octet more")]
        [Property("RFC", "8037 §3.1, 8032 §5.1.7")]
        [Property("Level", "MUST")]
        public async Task An_Ed25519_Signature_Not_Of_64_Octets_Opens_No_Account(String Signature)
        {

            using var key   = RawKey.Generate("EdDSA");

            var answer      = await Client.PostAsync(key, null, NewAccountURL, Agreed,
                                                     Body: jws => {
                                                         var    signature = RawBase64Url.Decode(jws.Signature);
                                                         Byte[] spoiled   = Signature == "cut short" ? signature[..^1] : [ .. signature, 0x00 ];
                                                         return RawJson.Object(("protected", RawJson.Quote(jws.Protected)),
                                                                               ("payload",   RawJson.Quote(jws.Payload)),
                                                                               ("signature", RawJson.Quote(RawBase64Url.Encode(spoiled))));
                                                     });

            AssertRefused(answer);

        }

    }

}
