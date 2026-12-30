using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using PKIConformance.Core;
using PKIConformance.Core.Peers;
using PKIConformance.Core.Scripted;
using PKIConformance.Core.Servers;

namespace PKIInterop.Diagonal.Tests
{

    /// <summary>
    /// The bench of the baseline diagonal (PLAN.md, section 4.7): Hermod's ACME
    /// client against the PKI's ACME server, both in this process, on the
    /// loopback - the client's "port 80", Hermod HTTP servers at 127.0.0.1 and
    /// ::1 with Hermod's http-01 responder, Hermod's dns-01 responder writing
    /// into the suite's own name server, which the PKI reads dns-01 through,
    /// and the recording of every exchange.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Both ends are this family's, so nothing here takes either at its word:
    /// every request Hermod sends is judged by RawACME (<see cref="WireForm.Judge"/>),
    /// every answer of the PKI's too (<see cref="WireForm.JudgeAnswers"/>), and a
    /// certificate by .NET, against the root the PKI made, its revocation by the
    /// suite's own reading of the PKI's CRL (<see cref="RawCRL"/>). A shared
    /// misreading of an RFC cannot hide behind the other side.
    /// </para>
    /// <para>
    /// Nothing needs WSL, Docker or openssl: the diagonal runs on every leg,
    /// in the default run. The name of http-01 is "localhost", which every
    /// resolver answers itself (RFC 6761, section 6.3) - the DNSClient the PKI
    /// resolves http-01 through since T-S5 as well.
    /// </para>
    /// </remarks>
    public abstract class DiagonalFixture
    {

        #region Data

        /// <summary>The name of the bench's http-01: one every resolver answers itself.</summary>
        protected const String Name = "localhost";

        /// <summary>
        /// A name of the suite's zone, for dns-01: its records are the suite's
        /// name server's, which the PKI reads dns-01 through. Not "localhost",
        /// which a resolver answers itself and sends to no server (RFC 6761,
        /// section 6.3) - Hermod's DNSClient too.
        /// </summary>
        protected const String ZoneName = "acme.test";

        private readonly List<IDisposable>  clients = [];

        #endregion

        #region Properties

        /// <summary>The PKI of the test, once started.</summary>
        protected PKIACMEServer              Server      { get; private set; } = null!;

        /// <summary>The suite's name server, which the PKI reads dns-01 through.</summary>
        protected ScriptedDNSServer          DNS         { get; private set; } = null!;

        /// <summary>The TXT records Hermod's dns-01 responder has written and not taken away: name to value.</summary>
        protected ConcurrentDictionary<String, String> OpenTXT { get; } = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>The client's web server on "port 80", at 127.0.0.1.</summary>
        protected HTTPServer                 Port80      { get; private set; } = null!;

        /// <summary>The same at ::1, where IPv6 is there.</summary>
        protected HTTPServer?                Port80v6    { get; private set; }

        /// <summary>The port both listen at - the PKI's http-01 port.</summary>
        protected UInt16                     HTTP01Port  { get; private set; }

        /// <summary>Hermod's http-01 responder, at <see cref="Port80"/>.</summary>
        protected HTTP01ChallengeResponder   HTTP01      { get; private set; } = null!;

        /// <summary>Hermod's dns-01 responder, writing into <see cref="DNS"/>.</summary>
        protected DNS01ChallengeResponder    DNS01       { get; private set; } = null!;

        /// <summary>Both responders, http-01 first.</summary>
        protected IACMEChallengeResponder[]  Responders
            => [ HTTP01, DNS01 ];

        /// <summary>Every exchange of the test's clients with the PKI.</summary>
        protected RecordingHandler           Wire        { get; private set; } = null!;

        /// <summary>What a red test shows: the PKI, every exchange.</summary>
        protected String                     Evidence
            => $"{Server?.Name}\n{Wire?.Log}";

        #endregion


        #region Setup / Teardown

        [SetUp]
        public void StartBench()
        {

            // A test of a cell of matrix B writes its line: the PKI is one more
            // server Hermod is tested against. The diagonal's own scenarios,
            // which no other server has, are no cells.
            var method = NUnit.Framework.Internal.TestExecutionContext.CurrentContext.CurrentTest.Method?.MethodInfo;

            if (method?.GetCustomAttributes<CellAttribute>().Any() == true)
                InteropMatrix.Declare(InteropCells.Servers, Revisions.PKI, Revisions.Hermod);

            Port80      = new HTTPServer(IPAddress: IPv4Address.Localhost,
                                         TCPPort:   IPPort.Zero,
                                         AutoStart: true);

            HTTP01Port  = Port80.TCPPort.ToUInt16();

            try
            {
                Port80v6 = new HTTPServer(IPAddress: IPv6Address.Localhost,
                                          TCPPort:   IPPort.Parse(HTTP01Port),
                                          AutoStart: true);
            }
            catch (Exception)
            {
                // No ::1 here, or the port taken at it: the test of IPv6 then says so.
                Port80v6 = null;
            }

            HTTP01      = new HTTP01ChallengeResponder();
            HTTP01.RegisterAt(Port80);

            if (Port80v6 is not null)
                HTTP01.RegisterAt(Port80v6);

            DNS         = new ScriptedDNSServer().AddBenchNames();
            OpenTXT.Clear();

            DNS01       = new DNS01ChallengeResponder(
                              Publish:   (name, value, ct) => { DNS.AddTXT(name, value); OpenTXT[name.TrimEnd('.')] = value; return Task.CompletedTask; },
                              Withdraw:  (name, value, ct) => { DNS.Clear(name);         OpenTXT.TryRemove(name.TrimEnd('.'), out _); return Task.CompletedTask; }
                          );

        }

        [TearDown]
        public async Task StopBench()
        {

            if (TestContext.CurrentContext.Result.Outcome.Status != NUnit.Framework.Interfaces.TestStatus.Passed && Wire is not null)
                TestContext.Out.WriteLine(Evidence);

            foreach (var client in clients)
                client.Dispose();

            clients.Clear();

            if (Server is not null)
                await Server.DisposeAsync();

            Wire?.Dispose();

            await DNS.DisposeAsync();
            await Port80.DisposeAsync();

            if (Port80v6 is not null)
                await Port80v6.DisposeAsync();

            // NUnit keeps the fixture for the next test: nothing of this one there.
            Server   = null!;
            Wire     = null!;
            Port80v6 = null;

        }

        /// <summary>
        /// The PKI of the test, with the settings of the options - validating
        /// http-01 at <see cref="HTTP01Port"/>, dns-01 through <see cref="DNS"/>.
        /// </summary>
        protected async Task<PKIACMEServer> StartPKIAsync(ACMEServerOptions? Options = null)
        {

            Server = await PKIACMEServer.StartAsync((Options ?? new ACMEServerOptions()) with {
                                                        HTTP01Port = HTTP01Port,
                                                        DNSClient  = DNS.NewDNSClient()
                                                    });

            Wire   = new RecordingHandler(Server.TLS.RootFile);

            return Server;

        }

        #endregion


        #region Clients

        /// <summary>
        /// A client of the PKI, with a new account key unless one is given, every
        /// exchange recorded.
        /// </summary>
        protected ACMEClient NewClient(ACMEAccountKey?  Key                        = null,
                                       Boolean          AllowUnadvertisedProfiles  = false)
        {

            var client = new ACMEClient(Server.DirectoryURL,
                                        Key ?? ACMEAccountKey.Generate(),
                                        HTTPHandler:                Wire,
                                        PollInterval:               TimeSpan.FromMilliseconds(100),
                                        PollTimeout:                TimeSpan.FromSeconds(30),
                                        AllowUnadvertisedProfiles:  AllowUnadvertisedProfiles);

            clients.Add(client);

            return client;

        }

        /// <summary>A client with an account: opened with a contact, the terms agreed.</summary>
        protected async Task<ACMEClient> ClientWithAccountAsync(ACMEAccountKey?  Key                        = null,
                                                                Boolean          AllowUnadvertisedProfiles  = false)
        {
            var client = NewClient(Key, AllowUnadvertisedProfiles);
            await client.CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true);
            return client;
        }

        /// <summary>A certificate for the names - <see cref="Name"/> by default - by both responders.</summary>
        protected Task<ACMECertificate> ObtainAsync(ACMEClient       Client,
                                                    params String[]  Names)

            => Client.ObtainCertificateAsync(Names.Length > 0 ? Names : [ Name ], Responders);

        /// <summary>How many challenges the clients answered so far: the POSTs of "{}" (RFC 8555, section 7.5.1).</summary>
        protected Int32 ChallengesAnswered
            => Wire.Exchanges.Count(exchange => exchange.Method == "POST" && PayloadOf(exchange.RequestBody) == "e30");

        private static String? PayloadOf(String RequestBody)
        {
            try
            {
                return System.Text.Json.Nodes.JsonNode.Parse(RequestBody)?["payload"]?.GetValue<String>();
            }
            catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException)
            {
                return null;
            }
        }

        #endregion


        #region AssertIssued(...)

        /// <summary>
        /// What Hermod was issued, judged by .NET: the leaf is for exactly the
        /// names, of the key asked for, for serverAuth, with the key identifier
        /// of its issuer; Hermod's fullchain is the leaf and the PKI's sub-CA -
        /// the root is the trust anchor, not sent (RFC 8555, section 7.4.2) -
        /// and it chains to the root the PKI made.
        /// </summary>
        protected X509Certificate2 AssertIssued(ACMECertificate      Certificate,
                                                IEnumerable<String>  Names,
                                                String               KeyAlgorithm  = "EC",
                                                Int32                KeySize       = 256)
        {

            var chain = new X509Certificate2Collection();
            chain.ImportFromPem(Certificate.FullChainPem);

            Assert.That(chain, Is.Not.Empty, $"no certificate in Hermod's fullchain: {Evidence}");

            var leaf      = chain[0];
            var expected  = Names.Select(Normalized).ToHashSet();
            var san       = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            var names     = (san?.EnumerateDnsNames().Select(name => name.ToLowerInvariant()) ?? []).
                                Concat(san?.EnumerateIPAddresses().Select(address => address.ToString()) ?? []).
                                ToHashSet();

            using var ec  = leaf.GetECDsaPublicKey();
            using var rsa = ec is null ? leaf.GetRSAPublicKey() : null;

            using var root    = X509Certificate2.CreateFromPem(Server.IssuingRootPEM);
            using var builder = new X509Chain();
            builder.ChainPolicy.TrustMode         = X509ChainTrustMode.CustomRootTrust;
            builder.ChainPolicy.RevocationMode    = X509RevocationMode.NoCheck;
            builder.ChainPolicy.CustomTrustStore.Add(root);
            builder.ChainPolicy.ExtraStore.AddRange(chain);

            var built     = builder.Build(leaf);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(names,                                                          Is.EquivalentTo(expected),           $"the names of the certificate: {Evidence}");
                Assert.That(ec is not null ? "EC" : rsa is not null ? "RSA" : "?",           Is.EqualTo(KeyAlgorithm),             "the kind of key");
                Assert.That(ec?.KeySize ?? rsa?.KeySize,                                    Is.EqualTo(KeySize),                  "the size of the key");
                Assert.That(leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().SelectMany(eku => eku.EnhancedKeyUsages.Cast<Oid>()).Select(oid => oid.Value),
                                                                                            Does.Contain("1.3.6.1.5.5.7.3.1"),    "serverAuth");
                Assert.That(leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>(),  Is.Not.Empty,                         "the key identifier of the issuer");
                Assert.That(Certificate.Certificate.RawData,                                Is.EqualTo(leaf.RawData),             "Hermod's certificate is the leaf of its fullchain");
                Assert.That(chain.Select(one => one.Subject).Skip(1),                       Is.EqualTo(new[] { "CN=PKIConformance ACME Sub" }), "the sub-CA comes along, the root does not");
                Assert.That(built,                                                          Is.True,                              $".NET builds Hermod's fullchain to the PKI's root: {String.Join("; ", builder.ChainStatus.Select(status => status.StatusInformation))}");
            }

            return leaf;

        }

        /// <summary>
        /// The PKI's CRL, read by the suite and verified by the sub-CA's key -
        /// the sub-CA of a certificate's fullchain.
        /// </summary>
        protected RawCRL CRLOf(ACMECertificate Certificate)
        {

            var der   = Server.CRL();

            Assert.That(der, Is.Not.Null, "the PKI has a CRL");

            var crl   = RawCRL.Parse(der!);
            var chain = new X509Certificate2Collection();
            chain.ImportFromPem(Certificate.FullChainPem);

            Assert.That(crl.SignedBy(chain[1]), Is.True, "the CRL is signed by the sub-CA that issued the certificate");

            return crl;

        }

        /// <summary>
        /// Every exchange of the test as RFC 8555 has it, by RawACME - what Hermod
        /// sent, and what the PKI answered.
        /// </summary>
        protected void AssertWire()
        {

            var requests = WireForm.Judge(Wire.Exchanges);
            var answers  = WireForm.JudgeAnswers(Wire.Exchanges);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(requests, Is.Empty, $"what Hermod sent the PKI:\n{String.Join("\n", requests)}\n{Evidence}");
                Assert.That(answers,  Is.Empty, $"what the PKI answered Hermod:\n{String.Join("\n", answers)}\n{Evidence}");
            }

        }

        /// <summary>A name in lower case, an address in its form of RFC 5952.</summary>
        protected static String Normalized(String Name)
            => System.Net.IPAddress.TryParse(Name, out var address) ? address.ToString() : Name.ToLowerInvariant();

        #endregion

    }

}
