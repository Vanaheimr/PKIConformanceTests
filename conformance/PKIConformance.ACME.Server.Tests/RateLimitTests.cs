using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests;

/// <summary>
/// RFC 8555, section 6.6: <i>"Creation of resources can be rate limited by
/// ACME servers to ensure fair usage and prevent abuse. Once the rate limit
/// is exceeded, the server MUST respond with an error with the type
/// "urn:ietf:params:acme:error:rateLimited". Additionally, the server SHOULD
/// send a Retry-After header field [RFC7231] indicating when the current
/// request may succeed again."</i>
/// </summary>
/// <remarks>
/// The trackers of ToDo T-S4. The server is started with a limit of three
/// new orders an account within an hour (<see cref="ACMEServerOptions.NewOrdersPerAccount"/>),
/// which it passes over until it has rate limits.
/// </remarks>
[TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
[Property("RFC", "8555 §6.6")]
public class RateLimitTests(String ServerName) : ACMEServerFixture(ServerName)
{

    private const Int32 Limit = 3;

    protected override ACMEServerOptions Options(UInt16 HTTP01Port)
        => new (HTTP01Port: HTTP01Port, NewOrdersPerAccount: new RateLimit(Limit, TimeSpan.FromHours(1)));

    /// <summary>
    /// ToDo T-S4: the new order beyond the limit is refused as rateLimited,
    /// with a Retry-After of when it may succeed - within the window, and
    /// not in the past.
    /// </summary>
    [Test]
    [Property("Level", "MUST")]
    [Category(TestCategories.ToDo)]
    [Property("ToDo", "T-S4")]
    public async Task A_New_Order_Beyond_The_Limit_Is_rateLimited_With_A_Retry_After()
    {

        var account = await NewAccountAsync();

        for (var n = 1; n <= Limit; n++)
            AssertStatus(await Client.NewOrderAsync(account, Loopback4), 201);

        var beyond  = await Client.NewOrderAsync(account, Loopback4);

        if (beyond.Status == 201)
            Assert.Fail($"T-S4: order {Limit + 1} within the hour of a limit of {Limit} was taken - no rate limits (RFC 8555, section 6.6) yet: {beyond}");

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

}
