using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Server.Tests
{

    /// <summary>
    /// Certificates of names, not addresses: names of the zone of the bench and
    /// its wildcards, proven by dns-01 (RFC 8555, section 8.4) at the name
    /// server of the bench - and the commonName a server gives them.
    /// </summary>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8555 §7.4, §8.4")]
    public class NameTests(String ServerName) : ACMEServerFixture(ServerName)
    {

        /// <summary>A name of 73 characters: more than a commonName holds, in labels of 63 at most.</summary>
        private static readonly String LongName = new String('x', 58) + ".long." + Zone;

        private static (String Type, String Value) DNSName(String Name)
            => ("dns", Name);

        /// <summary>
        /// A certificate of the identifiers, each proven by dns-01, of a CSR with
        /// the commonName, if one.
        /// </summary>
        private async Task<X509Certificate2> IssuedAsync(String? CommonName, params String[] Names)
        {

            var account     = await NewAccountAsync();
            var identifiers = Names.Select(DNSName).ToArray();
            var order       = await Client.ReadyOrderByDNS01Async(account, DNS, identifiers);

            Assert.That(order.Status, Is.EqualTo("ready"), $"the order of the arrangement: {order.JSON.ToJsonString()}");

            using var key   = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var finalize    = await Client.FinalizeAsync(account, order, RawCSR.CreateBase64Url(key, identifiers, CommonName));

            AssertStatus(finalize, 200);

            var done        = await Client.PollAsync(account, order.URL, answer => answer.StringOf("status") is not ("processing" or "ready"));
            var certificate = done.StringOf("certificate") ?? throw new AssertionException($"the order has no certificate: {done}");
            var chain       = await Client.PostAsGetAsync(account, certificate);

            AssertStatus(chain, 200);

            return X509Certificate2.CreateFromPem(chain.Text);

        }

        private static IReadOnlyList<String> DNSNamesOf(X509Certificate2 Certificate)

            => Certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault()?.EnumerateDnsNames().ToList() ?? [];

        private static IReadOnlyList<String> CommonNamesOf(X509Certificate2 Certificate)

            => [ .. Certificate.SubjectName.EnumerateRelativeDistinguishedNames()
                                           .Where (rdn => !rdn.HasMultipleElements && rdn.GetSingleElementType().Value == "2.5.4.3")
                                           .Select(rdn => rdn.GetSingleElementValue() ?? "") ];


        /// <summary>
        /// A name, proven by dns-01, and the certificate of it - for that name
        /// alone (section 7.4: <i>"the CSR MUST indicate the exact same set of
        /// requested identifiers as the initial newOrder request"</i>, and the
        /// certificate is of them).
        /// </summary>
        [Test]
        [Property("Level", "MUST")]
        public async Task A_Name_Proven_By_dns01_Is_Signed_For_It()
        {

            var name        = "www." + Zone;
            var certificate = await IssuedAsync(null, name);

            Assert.That(DNSNamesOf(certificate), Is.EquivalentTo(new[] { name }), certificate.ToString());

        }

        /// <summary>
        /// Section 7.1.3: a wildcard is ordered as "*." and its name, its
        /// authorization is of the name with <i>"wildcard": true</i>, proven by
        /// dns-01 - and the certificate is of the wildcard itself, beside its base
        /// name where that was ordered too.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.3, §7.1.4, §8.4")]
        [Property("Level", "MUST")]
        public async Task A_Wildcard_Proven_By_dns01_Is_Signed_For_It()
        {

            var certificate = await IssuedAsync(null, "*." + Zone, Zone);

            Assert.That(DNSNamesOf(certificate), Is.EquivalentTo(new[] { "*." + Zone, Zone }), certificate.ToString());

        }

        /// <summary>
        /// RFC 5280, appendix A: <i>"ub-common-name INTEGER ::= 64"</i>, the upper
        /// bound of the commonName. A server that takes a commonName from the
        /// names ordered - or from the CSR, which may ask for a longer one - signs
        /// none beyond it: an order whose first name is longer, beside a name that
        /// fits; a CSR whose commonName is that longer name; an order of that name
        /// alone.
        /// </summary>
        [TestCase("the first name long, and no commonName",    false, true)]
        [TestCase("a CSR whose commonName is the long name",   true,  true)]
        [TestCase("the long name alone, and no commonName",    false, false)]
        [Property("RFC", "5280 §4.1.2.6, appendix A")]
        [Property("Level", "MUST")]
        public async Task No_commonName_Has_More_Than_64_Characters(String Case, Boolean InTheCSR, Boolean AndAShortName)
        {

            var names       = AndAShortName ? new[] { LongName, "short." + Zone } : new[] { LongName };
            var certificate = await IssuedAsync(InTheCSR ? LongName : null, names);

            Assert.Multiple(() => {
                Assert.That(DNSNamesOf(certificate),    Is.EquivalentTo(names),                          certificate.ToString());
                Assert.That(CommonNamesOf(certificate), Has.All.Length.InRange(1, 64),                   certificate.ToString());
            });

        }

    }

}
