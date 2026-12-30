using System.Text.Json.Nodes;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Validation.Tests
{

    /// <summary>
    /// RFC 8659, Certification Authority Authorization: <i>"Before issuing a
    /// certificate, a compliant CA MUST check for publication of a relevant
    /// RRset. If such an RRset exists, a CA MUST NOT issue a certificate unless
    /// the CA determines that either (1) the certificate request is consistent
    /// with the applicable CAA RRset or (2) an exception specified in the
    /// relevant CP or CPS applies."</i> - and RFC 8555, section 7.1.1, the
    /// "caaIdentities" of the directory's meta, and section 6.7, the error "caa".
    /// </summary>
    /// <remarks>
    /// <para>
    /// Was ToDo T-S2, done in PKI `5ab8dee`. The names are proven by dns-01 at the bench's
    /// name server, which the server under test asks for CAA as well; the server
    /// was started with <see cref="ValidationFixture.CAAIdentity"/> as its CAA
    /// identity.
    /// </para>
    /// <para>
    /// Where a server refuses - at the new order, at the validation, at the
    /// finalization - is its own: each is taken, so long as it says "caa" and
    /// issues nothing.
    /// </para>
    /// </remarks>
    [TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
    [Property("RFC", "8659 §3")]
    public class CAAValidationTests(String ServerName) : ValidationFixture(ServerName)
    {

        /// <summary>A zone of its own, below the bench's, for each test.</summary>
        private static String NewZone()
            => $"caa-{Guid.NewGuid():N}"[..16] + ".acme.test";

        /// <summary>
        /// What came of asking for a certificate of the name, proven by dns-01:
        /// the certificate, or none - and every error type said on the way, and
        /// what was said.
        /// </summary>
        private sealed record Outcome(RawACMEIssued?         Issued,
                                      IReadOnlyList<String>  ErrorTypes,
                                      String                 Said);

        private static IEnumerable<String> ErrorTypesOf(JsonNode? Node)
        {

            if (Node is JsonObject json)
            {

                if (json["type"]?.GetValue<String>() is String type && type.StartsWith(RawACMEResponse.ErrorPrefix, StringComparison.Ordinal))
                    yield return type[RawACMEResponse.ErrorPrefix.Length..];

                foreach (var property in json)
                    foreach (var inner in ErrorTypesOf(property.Value))
                        yield return inner;

            }

            else if (Node is JsonArray array)
                foreach (var item in array)
                    foreach (var inner in ErrorTypesOf(item))
                        yield return inner;

        }

        private async Task<Outcome> AskAsync(String Name)
        {

            var types   = new List<String>();
            var said    = new List<String>();

            void Heard(RawACMEResponse Answer)
            {
                said.Add(Answer.ToString() + " " + Answer.Object?.ToJsonString());
                types.AddRange(ErrorTypesOf(Answer.Object));
            }

            var account = await Client.AccountAsync();
            var created = await Client.NewOrderAsync(account, ("dns", Name));
            Heard(created);

            if (created.Status != 201 || created.Location is not String orderURL || created.Object is not JsonObject json)
                return new Outcome(null, types, String.Join("\n", said));

            var order   = new RawACMEOrder(orderURL, json);

            foreach (var authorization in order.Authorizations)
            {
                var proven = await Client.ProveDNS01Async(account, authorization, DNS);
                Heard(proven);
                if (proven.StringOf("status") != "valid")
                    return new Outcome(null, types, String.Join("\n", said));
            }

            var ready   = await Client.PollAsync(account, order.URL, answer => answer.StringOf("status") != "pending");
            Heard(ready);

            if (ready.StringOf("status") != "ready" || ready.Object is not JsonObject readyJSON)
                return new Outcome(null, types, String.Join("\n", said));

            try
            {
                var issued = await Client.FinishAsync(account, new RawACMEOrder(order.URL, readyJSON), ("dns", Name));
                return new Outcome(issued, types, String.Join("\n", said));
            }
            catch (InvalidOperationException e)
            {
                said.Add(e.Message);
                var final = await Client.PostAsGetAsync(account, order.URL);
                Heard(final);
                types.AddRange(System.Text.RegularExpressions.Regex.Matches(e.Message, System.Text.RegularExpressions.Regex.Escape(RawACMEResponse.ErrorPrefix) + "([A-Za-z]+)").Select(match => match.Groups[1].Value));
                return new Outcome(null, types, String.Join("\n", said));
            }

        }

        private static void AssertRefusedByCAA(Outcome Outcome)
        {
            Assert.Multiple(() => {
                Assert.That(Outcome.Issued,     Is.Null,           $"issued for a name whose CAA forbids it (RFC 8659, section 3):\n{Outcome.Said}");
                Assert.That(Outcome.ErrorTypes, Does.Contain("caa"), $"the error \"caa\" (RFC 8555, section 6.7):\n{Outcome.Said}");
            });
        }


        /// <summary>
        /// Section 7.1.1, <i>"caaIdentities (optional, array of
        /// string): The hostnames that the ACME server recognizes as referring to
        /// itself for the purposes of CAA record validation"</i> - the one it was
        /// started with.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.1")]
        [Property("Level", "MAY")]
        public void The_meta_Names_Its_CAA_Identities()
        {

            var identities = (Client.Directory["meta"]?["caaIdentities"] as JsonArray)?.Select(node => node?.GetValue<String>()).ToArray();

            Assert.That(identities, Is.Not.Null.And.Contain(CAAIdentity), $"no \"caaIdentities\" in the meta of the directory: {Client.Directory.ToJsonString()}");

        }

        /// <summary>
        /// An "issue" property of another CA - at the name, or at its
        /// parent, which the CA climbs to (RFC 8659, section 3: <i>"the CAA RRset
        /// ... is the first non-empty RRset found by climbing the DNS name
        /// tree"</i>) - forbids the certificate.
        /// </summary>
        [TestCase("at the name")]
        [TestCase("at its parent")]
        [Property("RFC", "8659 §3, §4.2; 8555 §6.7")]
        [Property("Level", "MUST")]
        public async Task An_issue_Of_Another_CA_Forbids_The_Certificate(String Where)
        {

            var zone = NewZone();
            var name = $"www.{zone}";

            DNS.AddCAA(Where == "at the name" ? name : zone, 0, "issue", "another-ca.example");

            AssertRefusedByCAA(await AskAsync(name));

        }

        /// <summary>
        /// Section 4.1, <i>"Issuer Critical Flag: If the value is set
        /// to "1", the Property is critical. A CA MUST NOT issue certificates for
        /// any FQDN if the Relevant RRset for that FQDN contains a CAA critical
        /// Property for an unknown or unsupported Property Tag."</i>
        /// </summary>
        [Test]
        [Property("RFC", "8659 §4.1")]
        [Property("Level", "MUST")]
        public async Task A_Critical_Property_Unknown_Forbids_The_Certificate()
        {

            var name = $"www.{NewZone()}";

            DNS.AddCAA(name, 128, "x-unknown", "whatever");
            DNS.AddCAA(name, 0,   "issue",     CAAIdentity);

            AssertRefusedByCAA(await AskAsync(name));

        }

        /// <summary>
        /// The control of <see cref="A_Critical_Property_Unknown_Forbids_The_Certificate"/>:
        /// section 4.1 forbids the certificate for a property that is critical
        /// and unknown, both - the same unknown property, not critical, beside an
        /// "issue" of this CA, and an "issue" of this CA that is critical itself,
        /// a property every CA knows, allow it. A server that refuses either does
        /// not read the flag, or not the tag.
        /// </summary>
        [TestCase("unknown, not critical")]
        [TestCase("known, critical")]
        [Property("RFC", "8659 §4.1")]
        [Property("Level", "—")]
        public async Task A_Property_Not_Both_Critical_And_Unknown_Allows_The_Certificate(String Property)
        {

            var name = $"www.{NewZone()}";

            if (Property == "known, critical")
                DNS.AddCAA(name, 128, "issue", CAAIdentity);

            else
            {
                DNS.AddCAA(name, 0, "x-unknown", "whatever");
                DNS.AddCAA(name, 0, "issue",     CAAIdentity);
            }

            var outcome = await AskAsync(name);

            Assert.That(outcome.Issued, Is.Not.Null, outcome.Said);

        }

        /// <summary>
        /// Section 4.3: where the Relevant RRset has an "issuewild", it alone
        /// counts for a wildcard - one of another CA forbids the wildcard of the
        /// name, though "issue" names this CA - and it <i>"MUST be ignored"</i>
        /// for any other name: the name itself is signed for.
        /// </summary>
        [TestCase("*.", false)]
        [TestCase("",   true)]
        [Property("RFC", "8659 §4.3")]
        [Property("Level", "MUST")]
        public async Task An_issuewild_Of_Another_CA_Forbids_The_Wildcard_Alone(String Prefix, Boolean Issued)
        {

            var zone = NewZone();

            DNS.AddCAA(zone, 0, "issue",     CAAIdentity);
            DNS.AddCAA(zone, 0, "issuewild", "another-ca.example");

            var outcome = await AskAsync(Prefix + zone);

            if (Issued)
                Assert.That(outcome.Issued, Is.Not.Null, $"not issued for a name of no wildcard, which \"issuewild\" says nothing of:\n{outcome.Said}");
            else
                AssertRefusedByCAA(outcome);

        }

        /// <summary>
        /// The control of the ones above: an "issue" of this CA's own identity
        /// allows the certificate, and so does no CAA at all - a server that
        /// refuses either does not check CAA, it refuses names.
        /// </summary>
        [TestCase("of this CA")]
        [TestCase("none")]
        [Property("RFC", "8659 §3, §4.2")]
        [Property("Level", "—")]
        public async Task An_issue_Of_This_CA_Or_None_Allows_The_Certificate(String CAA)
        {

            var name = $"www.{NewZone()}";

            if (CAA == "of this CA")
                DNS.AddCAA(name, 0, "issue", CAAIdentity);

            var outcome = await AskAsync(name);

            Assert.That(outcome.Issued, Is.Not.Null, outcome.Said);

        }

    }

}
