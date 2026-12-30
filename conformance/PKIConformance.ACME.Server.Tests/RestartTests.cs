using NUnit.Framework;

using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// What a server answered stands after it restarts. RFC 8555, section 7.3.1:
    /// <i>"If the server already has an account registered with the provided
    /// account key, then it MUST return a response with status code 200 (OK)
    /// and provide the URL of that account in the Location header field."</i> -
    /// an account it answered 201 for is one it has registered, whether it was
    /// restarted since or not. And section 7.6: the server <i>"MUST consider at
    /// least the following accounts authorized for a given certificate: the
    /// account that issued the certificate"</i>.
    /// </summary>
    /// <remarks>
    /// The bench restarts the server under test on what it kept, at the same
    /// URLs (<see cref="IACMEServerUnderTest.RestartAsync"/>), and makes the
    /// writing of what it keeps fail for a while
    /// (<see cref="IACMEServerUnderTest.WritesFail"/>), as a disk that is full.
    /// A server that cannot keep a change may refuse it; what it must not do is
    /// say it made a change it then does not have. Orders and authorizations a
    /// server may forget in a restart: the RFCs say nothing of how long it keeps
    /// them, and these tests ask nothing of them.
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.3.1")]
    public class RestartTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        /// <summary>
        /// The server started again - and the nonces of the client's pool, of
        /// the server before, forgotten.
        /// </summary>
        private async Task RestartAsync()
        {
            await Server.RestartAsync();
            Client.ForgetNonces();
        }

        /// <summary>
        /// Whether the server has an account of the key at the URL: onlyReturnExisting,
        /// 200 and the URL - with the answer as evidence.
        /// </summary>
        private async Task<(Boolean Known, RawACMEResponse Answer)> KnowsAsync(RawACMEAccount Account)
        {
            var (_, look) = await Client.NewAccountAsync(Account.Key, """{"onlyReturnExisting":true}""");
            return (look.Status == 200 && look.Location == Account.URL, look);
        }

        /// <summary>
        /// The answer is a problem document of RFC 7807, of a status of 4xx or 5xx.
        /// </summary>
        private static void AssertAnyProblem(RawACMEResponse Answer)
        {
            Assert.Multiple(() => {
                Assert.That(Answer.Status,    Is.InRange(400, 599),                   $"the status: {Answer}");
                Assert.That(Answer.MediaType, Is.EqualTo("application/problem+json"), $"the media type: {Answer}");
                Assert.That(Answer.ErrorType, Is.Not.Null,                            $"an error type of ACME: {Answer}");
            });
        }


        #region Restart

        /// <summary>
        /// An account is found by its key after a restart, at the URL it had,
        /// and is valid.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task An_Account_Is_Known_After_A_Restart()
        {

            var account        = await NewAccountAsync();

            await RestartAsync();

            var (known, look)  = await KnowsAsync(account);
            var itself         = await Client.PostAsGetAsync(account, account.URL);

            Assert.Multiple(() => {
                Assert.That(known,                    Is.True,           $"onlyReturnExisting after the restart: {look}");
                Assert.That(itself.StringOf("status"), Is.EqualTo("valid"), $"the account after the restart: {itself}");
            });

        }

        /// <summary>
        /// A certificate is revoked by the account it was issued to after a
        /// restart - when the authorizations of its order may be gone, and the
        /// account counts as the one that issued it.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.6")]
        [Property("Level", "MUST")]
        public async Task The_Account_Of_A_Certificate_Revokes_It_After_A_Restart()
        {

            var account  = await NewAccountAsync();
            var issued   = await Client.IssueAsync(account, Host, Loopback4);

            await RestartAsync();

            var answer   = await Client.PostAsync(account, Client.Resource("revokeCert"),
                                                  RawJson.Object(("certificate", RawJson.Quote(RawBase64Url.Encode(issued.LeafDER)))));

            AssertStatus(answer, 200);

        }

        #endregion

        #region What could not be written

        /// <summary>
        /// A new account while the server cannot write: it may refuse it - but
        /// an account it answered 201 for, it has, after the disk works again and
        /// the server restarted.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.3, §7.3.1")]
        [Property("Level", "MUST")]
        public async Task An_Account_Answered_201_While_Writes_Fail_Is_Known_After_A_Restart()
        {

            var key = RawKey.Generate("ES256");

            RawACMEResponse answer;

            using (Server.WritesFail())
                (_, answer) = await Client.NewAccountAsync(key);

            if (answer.Status != 201)
                Assert.Pass($"refused while it could not write: {answer}");

            await RestartAsync();

            var (known, look) = await KnowsAsync(new RawACMEAccount(key, answer.Location!));

            Assert.That(known, Is.True, $"answered 201 ({answer}), and after the restart: {look}");

        }

        /// <summary>
        /// A new account the server cannot keep, refused: in a problem document
        /// (section 6.7: <i>"When the server responds with an error status, it
        /// SHOULD provide additional information using a problem document"</i>).
        /// </summary>
        [Test]
        [Property("RFC", "8555 §6.7")]
        [Property("Level", "SHOULD")]
        public async Task A_New_Account_Refused_While_Writes_Fail_Is_A_Problem_Document()
        {

            RawACMEResponse answer;

            using (Server.WritesFail())
                (_, answer) = await Client.NewAccountAsync();

            if (answer.Status is 200 or 201)
                Assert.Pass($"taken while it could not write, which the test of a restart judges: {answer}");

            AssertAnyProblem(answer);

        }

        /// <summary>
        /// An update while the server cannot write: section 7.3.2, <i>"If the
        /// server accepts the update, it MUST return a response with a 200 (OK)
        /// status code and the resulting account object."</i> - an update
        /// answered 200 has the new contacts in its answer, and still has them
        /// after a restart.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.3.2")]
        [Property("Level", "MUST")]
        public async Task An_Update_Answered_200_While_Writes_Fail_Is_Kept()
        {

            const String contacts = """["mailto:after@example.org"]""";

            var account   = await NewAccountAsync();

            RawACMEResponse answer;

            using (Server.WritesFail())
                answer = await Client.PostAsync(account, account.URL, $$"""{"contact":{{contacts}}}""");

            if (answer.Status != 200)
            {
                AssertAnyProblem(answer);
                return;
            }

            await RestartAsync();

            var after     = await Client.PostAsGetAsync(account, account.URL);

            Assert.Multiple(() => {
                Assert.That(answer.Object?["contact"]?.ToJsonString(), Is.EqualTo(contacts), $"the answer of 200: {answer}");
                Assert.That(after.Object?["contact"]?.ToJsonString(),  Is.EqualTo(contacts), $"the account after a restart: {after}");
            });

        }

        /// <summary>
        /// The key of an external account binding (section 7.3.4) that was sent
        /// with an account the server did not keep has opened no account - and
        /// opens one when the server can write again. An interpretation: the
        /// RFC does not say a key binds once; the PKI binds one account to a key,
        /// and a key whose account was refused has bound none.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.3.4")]
        [Property("Level", "—")]
        public async Task A_Binding_Of_An_Account_Not_Kept_Opens_One_Later()
        {

            var key          = RawKey.Generate("ES256");
            var (kid, mac)   = await Server.NewExternalAccountKeyAsync();
            var newAccount   = Client.Resource("newAccount");

            String Payload()
                => $$"""{"termsOfServiceAgreed":true,"externalAccountBinding":{{RawJWS.Sign(data => System.Security.Cryptography.HMACSHA256.HashData(mac, data),
                                                                                             new JWSHeader().SetString("alg", "HS256").SetString("kid", kid).SetString("url", newAccount).ToJSON(),
                                                                                             key.JWK.ToJSON()).ToFlattenedJSON()}}}""";

            RawACMEResponse first;

            using (Server.WritesFail())
                (_, first) = await Client.NewAccountAsync(key, Payload());

            if (first.Status is 200 or 201)
                Assert.Pass($"taken while it could not write, which the test of a restart judges: {first}");

            var (_, second)  = await Client.NewAccountAsync(key, Payload());

            Assert.That(second.Status, Is.EqualTo(201), $"refused while it could not write ({first}), and then: {second}");

        }

        #endregion

    }

    /// <summary>
    /// A server that cannot read what it kept, after a restart: it may refuse
    /// what it cannot keep, but an account it answered 201 for is one it has
    /// after the next restart (section 7.3.1). A fixture of its own, as its
    /// server is spoilt for good.
    /// </summary>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.3.1")]
    public class UnreadableStateTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        /// <summary>
        /// What the server kept made unreadable, the server started on it, and a
        /// new account asked for: refused, or one it still has after a restart
        /// on what is there then.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task An_Account_Answered_201_On_An_Unreadable_State_Is_Known_After_A_Restart()
        {

            await NewAccountAsync();

            await Server.RestartAsync(Unreadable: true);
            Client.ForgetNonces();

            var key          = RawKey.Generate("ES256");
            var (_, answer)  = await Client.NewAccountAsync(key);

            if (answer.Status != 201)
                Assert.Pass($"refused on what it could not read: {answer}");

            await Server.RestartAsync();
            Client.ForgetNonces();

            var (_, look)    = await Client.NewAccountAsync(key, """{"onlyReturnExisting":true}""");

            Assert.Multiple(() => {
                Assert.That(look.Status,   Is.EqualTo(200),             $"answered 201 ({answer}), and after the restart: {look}");
                Assert.That(look.Location, Is.EqualTo(answer.Location), look.ToString());
            });

        }

    }

}
