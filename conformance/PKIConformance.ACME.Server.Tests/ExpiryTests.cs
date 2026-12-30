using NUnit.Framework;

using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// RFC 8555, section 7.1.6: <i>"The order also moves to the "invalid" state
    /// if it expires"</i>; an authorization <i>"in the "valid" state, it can
    /// expire ("expired")"</i> - and "expires", of an order (section 7.1.3) and
    /// of an authorization (section 7.1.4): <i>"The timestamp after which the
    /// server will consider this order invalid"</i>.
    /// </summary>
    /// <remarks>
    /// The server goes by a clock of the bench (<see cref="BenchClock"/>), which
    /// stands still but where a test moves it: to the second an object says it
    /// expires, and a second after. It starts at a whole second, as "expires" is
    /// written to the second. Each test moves it forward from where the one
    /// before left it, never back.
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.1.6")]
    public class ExpiryTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        private readonly BenchClock clock = new (DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds())) { AutoAdvance = false };

        protected override ACMEServerOptions Options(UInt16 HTTP01Port)
            => new (HTTP01Port: HTTP01Port, Clock: clock);

        /// <summary>
        /// The server's time set - and the nonces of the client's pool, of an
        /// earlier time, forgotten.
        /// </summary>
        private void MoveTo(DateTimeOffset Time)
        {
            clock.Set(Time);
            Client.ForgetNonces();
        }

        private static DateTimeOffset ExpiresOf(RawACMEResponse Answer)
            => DateTimeOffset.Parse(Answer.StringOf("expires") ?? throw new AssertionException($"no \"expires\": {Answer}"));


        /// <summary>
        /// A pending order at the second of its "expires" is pending still -
        /// <i>"after which"</i> - and a second later invalid, with its
        /// authorization no longer pending.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.3, §7.1.6")]
        [Property("Level", "MUST")]
        public async Task A_Pending_Order_Is_invalid_After_Its_expires_Not_At_It()
        {

            var (account, order) = await PendingOrderAsync();
            var expires          = ExpiresOf(await Client.PostAsGetAsync(account, order.URL));

            MoveTo(expires);

            var at               = await Client.PostAsGetAsync(account, order.URL);
            var authzAt          = await Client.PostAsGetAsync(account, order.Authorizations[0]);

            MoveTo(expires.AddSeconds(1));

            var after            = await Client.PostAsGetAsync(account, order.URL);
            var authzAfter       = await Client.PostAsGetAsync(account, order.Authorizations[0]);

            Assert.Multiple(() => {
                Assert.That(at.StringOf("status"),         Is.EqualTo("pending"),                 $"at its expires: {at}");
                Assert.That(authzAt.StringOf("status"),    Is.EqualTo("pending"),                 $"its authorization at its expires: {authzAt}");
                Assert.That(after.StringOf("status"),      Is.EqualTo("invalid"),                 $"a second after: {after}");
                Assert.That(authzAfter.StringOf("status"), Is.Not.AnyOf("pending", "valid"),      $"its authorization a second after: {authzAfter}");
            });

        }

        /// <summary>
        /// A ready order - every authorization valid, for weeks yet - expires all
        /// the same: ready at its "expires", invalid a second later, and then
        /// finalized no more (section 7.4: <i>"the server MUST return a 403
        /// (Forbidden) error with a problem document of type
        /// "orderNotReady""</i>).
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.3, §7.1.6, §7.4")]
        [Property("Level", "MUST")]
        public async Task A_Ready_Order_Is_invalid_After_Its_expires_And_Not_Finalized()
        {

            var (account, order) = await ReadyOrderAsync();
            var expires          = ExpiresOf(await Client.PostAsGetAsync(account, order.URL));

            MoveTo(expires);

            var at               = await Client.PostAsGetAsync(account, order.URL);

            MoveTo(expires.AddSeconds(1));

            var after            = await Client.PostAsGetAsync(account, order.URL);
            using var key        = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            var finalize         = await Client.FinalizeAsync(account, order, RawCSR.CreateBase64Url(key, [ Loopback4 ]));

            Assert.Multiple(() => {
                Assert.That(at.StringOf("status"),    Is.EqualTo("ready"),   $"at its expires: {at}");
                Assert.That(after.StringOf("status"), Is.EqualTo("invalid"), $"a second after: {after}");
                AssertProblem(finalize, 403, "orderNotReady");
            });

        }

        /// <summary>
        /// A valid authorization is valid at the second of its "expires", and
        /// "expired" a second later - and a new order of its identifier then
        /// gets an authorization to prove anew, not the expired one.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.4, §7.1.6")]
        [Property("Level", "MUST")]
        public async Task A_Valid_Authorization_Is_expired_After_Its_expires_Not_At_It()
        {

            var (account, order) = await ReadyOrderAsync();
            var expires          = ExpiresOf(await Client.PostAsGetAsync(account, order.Authorizations[0]));

            MoveTo(expires);

            var at               = await Client.PostAsGetAsync(account, order.Authorizations[0]);

            MoveTo(expires.AddSeconds(1));

            var after            = await Client.PostAsGetAsync(account, order.Authorizations[0]);
            var again            = await Client.OrderAsync(account, Loopback4);
            var fresh            = await Client.PostAsGetAsync(account, again.Authorizations[0]);

            Assert.Multiple(() => {
                Assert.That(at.StringOf("status"),    Is.EqualTo("valid"),                  $"at its expires: {at}");
                Assert.That(after.StringOf("status"), Is.EqualTo("expired"),                $"a second after: {after}");
                Assert.That(again.Status,             Is.EqualTo("pending"),                again.JSON.ToJsonString());
                Assert.That(fresh.StringOf("status"), Is.EqualTo("pending"),                $"the authorization of the new order: {fresh}");
            });

        }

        /// <summary>
        /// The challenge of an authorization that expired pending, answered
        /// after: the authorization the server considers invalid since does not
        /// come back to life as valid - nor does its order.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.4, §7.1.6, §7.5.1")]
        [Property("Level", "MUST")]
        public async Task The_Challenge_Of_An_Expired_Authorization_Proves_Nothing()
        {

            var (account, order) = await PendingOrderAsync();
            var authz            = await Client.PostAsGetAsync(account, order.Authorizations[0]);
            var challenge        = RawACMEClient.ChallengeOf(authz, "http-01")!.Value;

            MoveTo(ExpiresOf(authz).AddSeconds(1));

            Host.Provision(challenge.Token, RawChallenge.KeyAuthorization(challenge.Token, account.Key.JWK));

            await Client.PostAsync(account, challenge.URL, "{}");
            await Client.PollWhileAsync(account, challenge.URL, "processing");

            var after            = await Client.PostAsGetAsync(account, order.Authorizations[0]);
            var orderAfter       = await Client.PostAsGetAsync(account, order.URL);

            Assert.Multiple(() => {
                Assert.That(after.StringOf("status"),      Is.Not.EqualTo("valid"),  after.ToString());
                Assert.That(orderAfter.StringOf("status"), Is.EqualTo("invalid"),    orderAfter.ToString());
            });

        }

        /// <summary>
        /// A nonce the server gave two days before is badNonce. RFC 8555 sets no
        /// lifetime of a nonce (section 6.5: <i>"ACME does not constrain how
        /// servers scope nonces"</i>); the PKI keeps one for an hour, and a
        /// nonce good for ever would be one the server has to keep for ever.
        /// No nonce is handed out between the jump and the request - the pool
        /// still holds the one of the account's answer - so the server judges
        /// the stale nonce by its age when it is used, not by a cleanup a new
        /// nonce would have set off first.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §6.5")]
        [Property("Level", "—")]
        public async Task A_Nonce_Of_Two_Days_Ago_Is_badNonce()
        {

            var account = await NewAccountAsync();
            var stale   = await Client.FreshNonceAsync();

            clock.Set(clock.GetUtcNow().AddDays(2));

            var answer  = await Client.PostAsync(account, account.URL, null, Header: header => header.SetString("nonce", stale));

            AssertProblem(answer, 400, "badNonce");

        }

    }

}
