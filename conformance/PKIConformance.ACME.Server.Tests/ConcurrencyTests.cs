using System.Text;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// Requests that arrive at once are answered as they would be one after the
    /// other. RFC 8555, section 7.3.1: <i>"If the server already has an account
    /// registered with the provided account key, then it MUST return a response
    /// with status code 200 (OK) and provide the URL of that account in the
    /// Location header field."</i> - one key has one account, however many
    /// requests for it arrive together, and every request after the first finds
    /// it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A server that looks whether a key has an account, and then opens one,
    /// opens two where two requests look before either opens - unless it looks
    /// again where it opens. The bench sends the requests of a round over
    /// connections opened before, each with its own nonce, signed before the
    /// first is sent, and lets them go together; a race it does not provoke in
    /// one round it may in the next. A server that passes may have been lucky;
    /// one that fails has been seen to fail.
    /// </para>
    /// <para>
    /// The window a race needs is narrow: in the PKI, a few microseconds between
    /// looking for the key's account and opening one, which 16 requests at once
    /// met in one round of about fifty. The requests carry an external account
    /// binding each (section 7.3.4) - of a key of its own where they are of one
    /// account key - whose payload, the account key's JWK, has 256 KB of white
    /// space in it: as good a JWK as without, which takes a server a while to
    /// read. A server reads the binding between looking and opening, and the
    /// PKI's window widens so that nine rounds of ten meet it; 10 rounds meet it
    /// almost always.
    /// </para>
    /// <para>
    /// Where the requests are of different keys and one key of a binding, the
    /// window is narrower: between looking whether the binding's key opened an
    /// account and opening one, the PKI only checks the binding's MAC. With 1 MB
    /// of white space, one round of four or five meets it; 20 rounds meet it
    /// almost always.
    /// </para>
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.3.1")]
    public class ConcurrencyTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        /// <summary>
        /// How many requests go at once.
        /// </summary>
        private const Int32 AtOnce = 16;

        /// <summary>
        /// How many rounds a test of one account key sends, and the white space
        /// in the JWK of each binding.
        /// </summary>
        private const Int32 Rounds = 10, Space = 256_000;

        /// <summary>
        /// How many rounds a test of one key of a binding sends, and the white
        /// space in the JWK of each binding.
        /// </summary>
        private const Int32 BindingRounds = 20, BindingSpace = 1_000_000;


        #region (private) AtOnceAsync(Requests)

        /// <summary>
        /// newAccount requests of the keys, with the payloads, sent at once - and
        /// their answers, in the order of the requests.
        /// </summary>
        private async Task<RawACMEResponse[]> AtOnceAsync(IReadOnlyList<(RawKey Key, String Payload)> Requests)
        {

            var url     = Client.Resource("newAccount");

            // As many nonces as requests, fetched at once - which opens as many
            // connections, so no request waits for one to be opened.
            var nonces  = await Task.WhenAll(Requests.Select(_ => Client.FreshNonceAsync()));

            var bodies  = Requests.Select((request, i) => Encoding.UTF8.GetBytes(
                                              RawJWS.Sign(request.Key,
                                                          new JWSHeader().SetString("alg",   request.Key.Algorithm).
                                                                          Set      ("jwk",   request.Key.JWK.ToJSON()).
                                                                          SetString("nonce", nonces[i]).
                                                                          SetString("url",   url).
                                                                          ToJSON(),
                                                          request.Payload).ToFlattenedJSON())).
                                   ToArray();

            var go      = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var sends   = bodies.Select(async body => {
                                            await go.Task;
                                            return await Client.SendAsync(HttpMethod.Post, url, body);
                                        }).
                                 ToArray();

            go.SetResult();

            return await Task.WhenAll(sends);

        }

        #endregion

        #region (private) Binding(Key, KeyId, MACKey)

        /// <summary>
        /// The payload of a newAccount request of the key, with an external
        /// account binding (section 7.3.4) of the key identifier and MAC key -
        /// whose payload is the JWK of the key, with white space in it.
        /// </summary>
        private String Binding(RawKey Key, String KeyId, Byte[] MACKey, Int32 Space = Space)

            => $$"""{"termsOfServiceAgreed":true,"externalAccountBinding":{{RawJWS.Sign(data => System.Security.Cryptography.HMACSHA256.HashData(MACKey, data),
                                                                                        new JWSHeader().SetString("alg", "HS256").SetString("kid", KeyId).SetString("url", Client.Resource("newAccount")).ToJSON(),
                                                                                        Key.JWK.ToJSON().Insert(1, new String(' ', Space))).ToFlattenedJSON()}}}""";

        #endregion

        #region (private) OfOneKeyAsync(Key)

        /// <summary>
        /// Requests of the key, as many as go at once, each with a binding of a
        /// key of its own - and their answers.
        /// </summary>
        private async Task<RawACMEResponse[]> OfOneKeyAsync(RawKey Key)
        {

            var bindings = new List<(String KeyId, Byte[] MACKey)>();

            for (var i = 0; i < AtOnce; i++)
                bindings.Add(await Server.NewExternalAccountKeyAsync());

            return await AtOnceAsync([.. bindings.Select(binding => (Key, Binding(Key, binding.KeyId, binding.MACKey)))]);

        }

        #endregion

        #region (private) Show(Answers)

        /// <summary>
        /// The answers, one a line: what a failure shows.
        /// </summary>
        private static String Show(IEnumerable<RawACMEResponse> Answers)
            => String.Join(Environment.NewLine, Answers.Select(answer => answer.ToString()));

        #endregion


        #region One key

        /// <summary>
        /// Requests of one key at once open one account: one 201, and every
        /// other answer of 2xx with its URL - and the key finds that account
        /// after them.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task Requests_Of_One_Key_At_Once_Open_One_Account()
        {

            for (var round = 1; round <= Rounds; round++)
            {

                var key      = RawKey.Generate("ES256");
                var answers  = await OfOneKeyAsync(key);

                var created  = answers.Where(answer => answer.Status == 201).ToArray();
                var taken    = answers.Where(answer => answer.Status is 200 or 201).ToArray();

                Assert.That(created, Has.Length.EqualTo(1), $"round {round}, one 201:{Environment.NewLine}{Show(answers)}");

                var url      = created[0].Location;

                Assert.That(taken.Select(answer => answer.Location), Is.All.EqualTo(url), $"round {round}, one URL:{Environment.NewLine}{Show(answers)}");

                var (_, look) = await Client.NewAccountAsync(key, """{"onlyReturnExisting":true}""");

                Assert.Multiple(() => {
                    Assert.That(look.Status,   Is.EqualTo(200), $"round {round}, the key after them: {look}");
                    Assert.That(look.Location, Is.EqualTo(url), $"round {round}, the key after them: {look}");
                });

            }

        }

        /// <summary>
        /// Requests of one key at once: every one but the one that opened the
        /// account is answered 200 with its URL - as it would be one after the
        /// other.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        [Property("Finding", "S-21")]
        public async Task Requests_Of_One_Key_At_Once_Are_Answered_200_But_The_First()
        {

            for (var round = 1; round <= Rounds; round++)
            {

                var key      = RawKey.Generate("ES256");
                var answers  = await OfOneKeyAsync(key);

                Assert.That(answers.Select(answer => answer.Status), Is.All.AnyOf(200, 201), $"round {round}:{Environment.NewLine}{Show(answers)}");

            }

        }

        #endregion

        #region One key of an external account binding

        /// <summary>
        /// Accounts of different keys at once, with one key of an external
        /// account binding (section 7.3.4): as many are opened as one after the
        /// other. Where the server lets a binding's key open a second account,
        /// every one of them is; where it refuses the second, one is - and every
        /// other is refused as the second is, and its key has no account.
        /// </summary>
        /// <remarks>
        /// An interpretation: the RFC does not say whether a key of a binding
        /// binds once. The test asks the server first, one after the other, and
        /// then holds it to its own answer.
        /// </remarks>
        [Test]
        [Property("RFC", "8555 §7.3.4")]
        [Property("Level", "—")]
        public async Task A_Key_Of_A_Binding_Opens_As_Many_Accounts_At_Once_As_One_After_The_Other()
        {

            #region One after the other

            var (kid, mac)    = await Server.NewExternalAccountKeyAsync();

            var firstKey      = RawKey.Generate("ES256");
            var (_, first)    = await Client.NewAccountAsync(firstKey, Binding(firstKey, kid, mac));

            AssertStatus(first, 201);

            var secondKey     = RawKey.Generate("ES256");
            var (_, second)   = await Client.NewAccountAsync(secondKey, Binding(secondKey, kid, mac));

            var bindsOnce     = second.Status != 201;

            if (bindsOnce)
                AssertProblem(second, null);

            #endregion

            for (var round = 1; round <= BindingRounds; round++)
            {

                (kid, mac)    = await Server.NewExternalAccountKeyAsync();

                var keys      = Enumerable.Range(0, AtOnce).Select(_ => RawKey.Generate("ES256")).ToArray();
                var answers   = await AtOnceAsync([.. keys.Select(key => (key, Binding(key, kid, mac, BindingSpace)))]);

                if (!bindsOnce)
                {
                    Assert.That(answers.Select(answer => answer.Status), Is.All.EqualTo(201), $"round {round}, as the second one after the other ({second}):{Environment.NewLine}{Show(answers)}");
                    continue;
                }

                var created   = answers.Where(answer => answer.Status == 201).ToArray();
                var refused   = answers.Where(answer => answer.Status != 201).ToArray();

                Assert.Multiple(() => {

                    Assert.That(created, Has.Length.EqualTo(1), $"round {round}, one 201:{Environment.NewLine}{Show(answers)}");

                    Assert.That(refused.Select(answer => (answer.Status, answer.ErrorType)), Is.All.EqualTo((second.Status, second.ErrorType)),
                                $"round {round}, refused as the second one after the other ({second}):{Environment.NewLine}{Show(answers)}");

                });

                for (var i = 0; i < keys.Length; i++)
                {

                    if (answers[i].Status == 201)
                        continue;

                    var (_, look) = await Client.NewAccountAsync(keys[i], """{"onlyReturnExisting":true}""");

                    Assert.That(look.Status, Is.Not.EqualTo(200), $"round {round}, a key refused ({answers[i]}) has no account: {look}");

                }

            }

        }

        #endregion

    }

}
