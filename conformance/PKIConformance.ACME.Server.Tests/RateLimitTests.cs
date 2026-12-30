using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// RFC 8555, section 6.6: <i>"Creation of resources can be rate limited by
    /// ACME servers to ensure fair usage and prevent abuse. Once the rate limit
    /// is exceeded, the server MUST respond with an error with the type
    /// "urn:ietf:params:acme:error:rateLimited". Additionally, the server SHOULD
    /// send a Retry-After header field [RFC7231] indicating when the current
    /// request may succeed again."</i>
    /// </summary>
    /// <remarks>
    /// Was ToDo T-S4, done in PKI `48efc2c`. The server is started with a limit of
    /// three new orders an account within an hour (<see cref="ACMEServerOptions.NewOrdersPerAccount"/>).
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §6.6")]
    public class RateLimitTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        private const Int32 Limit = 3;

        /// <summary>
        /// The server's clock, which stands still unless a test moves it: the
        /// orders of a test are placed at one second.
        /// </summary>
        private readonly BenchClock clock = new (DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds())) { AutoAdvance = false };

        protected override ACMEServerOptions Options(UInt16 HTTP01Port)
            => new (HTTP01Port: HTTP01Port, NewOrdersPerAccount: new RateLimit(Limit, TimeSpan.FromHours(1)), Clock: clock);

        /// <summary>
        /// The new order beyond the limit is refused as rateLimited,
        /// with a Retry-After of when it may succeed - within the window, and
        /// not in the past.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task A_New_Order_Beyond_The_Limit_Is_rateLimited_With_A_Retry_After()
        {

            var account = await NewAccountAsync();

            for (var n = 1; n <= Limit; n++)
            {
                AssertStatus(await Client.NewOrderAsync(account, Loopback4), 201);
                if (n == 1)
                    clock.Set(clock.GetUtcNow().AddSeconds(1));
            }

            var beyond  = await Client.NewOrderAsync(account, Loopback4);

            if (beyond.Status == 201)
                Assert.Fail($"order {Limit + 1} within the hour of a limit of {Limit} was taken - no rate limits (RFC 8555, section 6.6): {beyond}");

            var retryAfter = beyond.Header("Retry-After");

            Assert.Multiple(() => {
                AssertProblem(beyond, null, "rateLimited");
                Assert.That(retryAfter,                                                       Is.Not.Null,                       $"SHOULD: a Retry-After: {beyond}");
                Assert.That(Int32.TryParse(retryAfter, out var seconds) ? seconds : -1,       Is.InRange(1, 3600),               $"seconds, within the window: {retryAfter}");
            });

        }

        /// <summary>
        /// The control: a limit of one account is no limit of another.
        /// </summary>
        [Test]
        [Property("Level", "—")]
        public async Task The_Limit_Of_One_Account_Is_None_Of_Another()
        {

            var first   = await NewAccountAsync();

            for (var n = 0; n <= Limit; n++)
                await Client.NewOrderAsync(first, Loopback4);

            var second  = await NewAccountAsync();

            AssertStatus(await Client.NewOrderAsync(second, Loopback4), 201);

        }

        /// <summary>
        /// The Retry-After says <i>"when the current request may succeed
        /// again"</i>: once the server's clock is at it, the new order refused
        /// before is taken - not refused again, with a Retry-After of nothing.
        /// </summary>
        /// <remarks>
        /// The first order a second before the others, so that at the Retry-After
        /// the first alone has left the window, and the others are still in it.
        /// The clock moved by the seconds the Retry-After names, to the second;
        /// the nonces of the client's pool, of an earlier time, forgotten.
        /// </remarks>
        [Test]
        [Property("Level", "SHOULD")]
        public async Task A_New_Order_At_Its_Retry_After_Is_Taken()
        {

            var account = await NewAccountAsync();

            for (var n = 1; n <= Limit; n++)
            {
                AssertStatus(await Client.NewOrderAsync(account, Loopback4), 201);
                if (n == 1)
                    clock.Set(clock.GetUtcNow().AddSeconds(1));
            }

            var beyond  = await Client.NewOrderAsync(account, Loopback4);

            if (beyond.Status == 201)
                Assert.Ignore($"order {Limit + 1} within the hour was taken: no rate limits, which A_New_Order_Beyond_The_Limit_Is_rateLimited_With_A_Retry_After finds");

            if (!Int32.TryParse(beyond.Header("Retry-After"), out var seconds))
                Assert.Ignore($"no Retry-After in seconds, which A_New_Order_Beyond_The_Limit_Is_rateLimited_With_A_Retry_After finds: {beyond}");

            clock.Set(clock.GetUtcNow().AddSeconds(seconds));
            Client.ForgetNonces();

            AssertStatus(await Client.NewOrderAsync(account, Loopback4), 201);

        }

    }

}
