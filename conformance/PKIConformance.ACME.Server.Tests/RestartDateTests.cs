using System.Globalization;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// What a server answered stands after it restarts, whatever the day and
    /// whatever the culture of the process it runs in. RFC 8555, section 7.3.1:
    /// <i>"If the server already has an account registered with the provided
    /// account key, then it MUST return a response with status code 200 (OK)
    /// and provide the URL of that account in the Location header field."</i>
    /// </summary>
    /// <remarks>
    /// The server's clock is at the 13th of the month, a day that is no month;
    /// the process reads dates as a culture that names the day first. A server
    /// that reads the dates it wrote by the culture's reading, and not by the
    /// format it wrote them in, finds them no dates on the 13th to the 31st, and
    /// on the 1st to the 12th takes the day for the month. That
    /// <see cref="RestartTests"/> sees on such days alone, where the bench runs
    /// in such a culture; here on every day, in every culture the bench runs in.
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.3.1")]
    public class RestartDateTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        /// <summary>
        /// The 13th of this month, at noon UTC.
        /// </summary>
        private static readonly DateTimeOffset Thirteenth
            = new (DateTimeOffset.UtcNow.Year, DateTimeOffset.UtcNow.Month, 13, 12, 0, 0, TimeSpan.Zero);

        private readonly BenchClock clock = new (Thirteenth);

        protected override ACMEServerOptions Options(UInt16 HTTP01Port)
            => new (HTTP01Port: HTTP01Port, Clock: clock);


        /// <summary>
        /// An account opened on the 13th is found by its key after a restart in
        /// a culture of the day first, at the URL it had.
        /// </summary>
        /// <remarks>
        /// The culture is the one of the test's flow, which the server restarted
        /// in it reads its state in, and of the threads that set none; both set
        /// back after.
        /// </remarks>
        [TestCase("de-DE")]
        [TestCase("en-GB")]
        [Property("Level", "MUST")]
        [Property("Finding", "S-23")]
        public async Task An_Account_Of_The_13th_Is_Known_After_A_Restart_In_A_Culture_Of_The_Day_First(String Culture)
        {

            CultureInfo culture;

            try
            {
                culture = CultureInfo.GetCultureInfo(Culture);
            }
            catch (CultureNotFoundException)
            {
                Assert.Ignore($"the culture {Culture} is not here: .NET runs without the cultures of ICU");
                return;
            }

            var account   = await NewAccountAsync();

            var before    = (Flow: CultureInfo.CurrentCulture, Default: CultureInfo.DefaultThreadCurrentCulture);

            try
            {

                CultureInfo.CurrentCulture               = culture;
                CultureInfo.DefaultThreadCurrentCulture  = culture;

                await Server.RestartAsync();
                Client.ForgetNonces();

                var (_, look) = await Client.NewAccountAsync(account.Key, """{"onlyReturnExisting":true}""");

                Assert.Multiple(() => {
                    Assert.That(look.Status,   Is.EqualTo(200),         $"onlyReturnExisting after the restart: {look}");
                    Assert.That(look.Location, Is.EqualTo(account.URL), $"the URL of the account after the restart: {look}");
                });

            }
            finally
            {
                CultureInfo.CurrentCulture               = before.Flow;
                CultureInfo.DefaultThreadCurrentCulture  = before.Default;
            }

        }

    }

}
