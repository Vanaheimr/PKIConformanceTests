using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using PKIConformance.Core;
using PKIConformance.Core.Scripted;

namespace PKIConformance.ACME.Client.Tests
{

    /// <summary>
    /// PLAN.md, section 0.3: every name is resolved through Hermod's DNSClient,
    /// never through the operating system - the ACME client's own connections to
    /// its server among them (was ToDo T-C11, done in Hermod #459).
    /// </summary>
    [TestFixture]
    [Property("RFC", "PLAN §0.3")]
    public class NameResolutionTests : ClientFixture
    {

        /// <summary>
        /// The client is given a DNSClient - the bench's name server, which alone
        /// knows "ca.acme.test" - and reaches its directory through it.
        /// Was ToDo T-C11, done in Hermod #459.
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task The_Directory_Is_Reached_Through_Hermod_s_DNSClient()
        {

            await using var dns = new ScriptedDNSServer();
            dns.AddAddress("ca.acme.test", IPAddress.Loopback);

            using var dnsClient = dns.NewDNSClient();
            using var client    = new ACMEClient(new Uri($"http://ca.acme.test:{Server.Port}/directory"),
                                                 ACMEAccountKey.Generate(),
                                                 DNSClient: dnsClient);

            Assert.That(client.DNSClient, Is.SameAs(dnsClient));

            await client.GetDirectoryAsync();

            Assert.That(dns.QuestionsFor("ca.acme.test"), Is.Not.Empty);

        }

    }

}
