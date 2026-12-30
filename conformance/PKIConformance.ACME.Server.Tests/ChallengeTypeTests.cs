using NUnit.Framework;

using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// A server that offers one type of challenge, not every one it has - RFC
    /// 8555, section 8: <i>"The choice of which challenges to offer to a client
    /// under which circumstances is a matter of server policy."</i> Its
    /// authorizations offer that type alone (section 7.1.4, <i>"the challenges
    /// that the client can fulfill"</i>), an identifier it proves is ordered and
    /// proven by it, and one no challenge of it proves is refused (section 7.4).
    /// </summary>
    /// <remarks>
    /// Each server under test twice: with http-01 alone, with dns-01 alone. A
    /// server with none is no configuration: the PKI refuses one that names no
    /// challenge type.
    /// </remarks>
    [TestFixtureSource(nameof(Configurations))]
    [Property("RFC", "8555 §8, §7.1.4")]
    public class ChallengeTypeTests(String ServerName, String Offered) : ACMEServerFixture(ServerName)
    {

        public static IEnumerable<TestFixtureData> Configurations
            => ServersUnderTest.All.SelectMany(server => new[] { "http-01", "dns-01" }.Select(offered => new TestFixtureData(server, offered)));

        protected override ACMEServerOptions Options(UInt16 HTTP01Port)
            => new (HTTP01Port: HTTP01Port, Challenges: [ Offered ]);

        /// <summary>
        /// An identifier the offered type proves: an address by http-01 (RFC
        /// 8738, section 7: never by dns-01), a name of the bench's zone by
        /// dns-01.
        /// </summary>
        private (String Type, String Value) Provable
            => Offered == "http-01" ? Loopback4 : ("dns", "www." + Zone);

        /// <summary>
        /// An identifier the offered type cannot prove: a wildcard, where only
        /// http-01 is offered (section 7.1.3: a wildcard is proven by dns-01 at
        /// the PKI, as at Let's Encrypt); an address, where only dns-01 is (RFC
        /// 8738, section 7: <i>"The existing "dns-01" challenge MUST NOT be used to
        /// validate IP identifiers."</i>).
        /// </summary>
        private (String Type, String Value) Unprovable
            => Offered == "http-01" ? ("dns", "*." + Zone) : Loopback4;


        /// <summary>
        /// A name - and an address, where http-01 is offered - is ordered, and
        /// each authorization offers the one type the server offers: no other,
        /// and not none.
        /// </summary>
        [Test]
        [Property("Level", "—")]
        public async Task An_Authorization_Offers_The_Type_Offered_Alone()
        {

            (String Type, String Value)[] identifiers = Offered == "http-01"
                                                            ? [ ("dns", "www." + Zone), Loopback4 ]
                                                            : [ ("dns", "www." + Zone) ];

            var account = await NewAccountAsync();
            var answer  = await Client.NewOrderAsync(account, identifiers);

            AssertStatus(answer, 201);

            var authzs  = await Task.WhenAll((answer.Object?["authorizations"]?.AsArray() ?? []).Select(url => Client.PostAsGetAsync(account, url!.GetValue<String>())));

            Assert.That(authzs, Has.Length.EqualTo(identifiers.Length), answer.ToString());

            using (Assert.EnterMultipleScope())
            {
                foreach (var authz in authzs)
                    Assert.That((authz.Object?["challenges"]?.AsArray() ?? []).Select(challenge => challenge?["type"]?.GetValue<String>()),
                                Is.EqualTo(new[] { Offered }),
                                authz.ToString());
            }

        }

        /// <summary>
        /// Section 7.1.4: <i>"a server should consider any one of the challenges
        /// sufficient to make the authorization valid"</i> - the one offered
        /// proves the identifier, and the order is ready.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.4, §7.5.1")]
        [Property("Level", "SHOULD")]
        public async Task An_Identifier_Is_Proven_By_The_Type_Offered()
        {

            var account = await NewAccountAsync();
            var order   = await Client.OrderAsync(account, Provable);
            var proven  = Offered == "http-01"
                              ? await Client.ProveHTTP01Async(account, order.Authorizations.Single(), Host)
                              : await Client.ProveDNS01Async (account, order.Authorizations.Single(), DNS);

            Assert.That(proven.StringOf("status"), Is.EqualTo("valid"), proven.ToString());

            var ready   = await Client.PollWhileAsync(account, order.URL, "pending");

            Assert.That(ready.StringOf("status"), Is.EqualTo("ready"), ready.ToString());

        }

        /// <summary>
        /// Section 7.4: <i>"The server MUST return an error if it cannot fulfill
        /// the request as specified"</i> - an identifier no challenge it offers
        /// proves is refused, and no order is placed.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.4, §6.7; 8738 §7")]
        [Property("Level", "MUST")]
        public async Task An_Identifier_No_Type_Offered_Proves_Is_Refused()
        {

            var account = await NewAccountAsync();
            var answer  = await Client.NewOrderAsync(account, Unprovable);

            Assert.Multiple(() => {
                AssertProblem(answer, null, "rejectedIdentifier", "unsupportedIdentifier");
                Assert.That(answer.Location, Is.Null, answer.ToString());
            });

        }

    }

}
