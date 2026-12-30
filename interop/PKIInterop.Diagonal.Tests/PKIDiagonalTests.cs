using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Peers;
using PKIConformance.Core.Servers;

namespace PKIInterop.Diagonal.Tests
{

    /// <summary>
    /// The baseline diagonal (PLAN.md, section 4.7, principle 5): Hermod's ACME
    /// client and certificate manager against the PKI's ACME server - the
    /// scenarios of the PKI's own ACMETests, and the cells of matrix B that
    /// Pebble, step-ca and Boulder fill, with the PKI as one more server.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The PKI's ACMETests run Hermod's client against the PKI as well, and
    /// judge the outcome by the PKI's and Hermod's own objects. Here every
    /// request and every answer is judged by RawACME besides, every certificate
    /// by .NET and every revocation by the suite's own reading of the CRL.
    /// </para>
    /// <para>
    /// What the PKI has no knob for is no cell here: storms of badNonce, chains
    /// of other lengths, alternate roots (Pebble's); the renewal by a third of
    /// the lifetime, as the PKI always has a window (step-ca's). The scenarios
    /// of the PKI's ACMETests no other server was asked yet are rows of their
    /// own - a binding of eight at once, a name refused, a challenge no one
    /// answers, the one profile, a certificate replaced once, a revocation by a
    /// stranger.
    /// </para>
    /// </remarks>
    [Property("RFC", "8555 §7, §8; 8738; 9773; draft-ietf-acme-profiles")]
    public sealed class PKIDiagonalTests : DiagonalFixture
    {

        #region Directory and accounts (RFC 8555, sections 7.1.1, 7.3)

        [Test, Property("RFC", "8555 §7.1.1, 9773 §4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodDirectory)]
        public async Task Hermod_Reads_The_Directory_As_RawACME_Reads_It()
        {

            var pki       = await StartPKIAsync(new ACMEServerOptions(TermsOfService: "https://acme.test/terms"));
            var directory = await NewClient().GetDirectoryAsync();
            var raw       = JsonNode.Parse(Wire.Exchanges.First(exchange => exchange.Method == "GET").ResponseBody)!.AsObject();

            String? Of(String Name)
                => raw[Name]?.GetValue<String>();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(directory.NewNonce?.ToString(),          Is.EqualTo(Of("newNonce")),    Evidence);
                Assert.That(directory.NewAccount?.ToString(),        Is.EqualTo(Of("newAccount")),  Evidence);
                Assert.That(directory.NewOrder?.ToString(),          Is.EqualTo(Of("newOrder")),    Evidence);
                Assert.That(directory.RevokeCertificate?.ToString(), Is.EqualTo(Of("revokeCert")),  Evidence);
                Assert.That(directory.RenewalInfo?.ToString(),       Is.EqualTo(Of("renewalInfo")), Evidence);
                Assert.That(directory.TermsOfService?.ToString(),    Is.EqualTo(raw["meta"]?["termsOfService"]?.GetValue<String>()), Evidence);
                Assert.That(directory.TermsOfService?.ToString(),    Is.EqualTo("https://acme.test/terms"), Evidence);
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodAccount)]
        public async Task An_Account_Is_Opened_With_A_Contact_And_The_Terms()
        {

            await StartPKIAsync();

            var client  = NewClient();
            var account = await client.CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true);
            var kept    = Server.Accounts().Single();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(account.Created,   Is.True,                                        Evidence);
                Assert.That(account.Status,    Is.EqualTo("valid"),                            Evidence);
                Assert.That(account.Contacts,  Is.EqualTo(new[] { "mailto:admin@acme.test" }), Evidence);
                Assert.That(client.AccountURL, Is.EqualTo(account.URL),                        Evidence);
                Assert.That(kept.Contacts,     Is.EqualTo(new[] { "mailto:admin@acme.test" }), "as the PKI keeps it");
                Assert.That(kept.Thumbprint,   Is.EqualTo(RawJWK.Parse(client.AccountKey.JWK.ToString()).Thumbprint), "the key the PKI keeps is Hermod's, by RawACME's thumbprint (RFC 7638)");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.3.1"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodAccountFound)]
        public async Task The_Same_Key_Finds_The_Same_Account()
        {

            await StartPKIAsync();

            using var key    = ACMEAccountKey.Generate();
            var       opened = await NewClient(key).CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true);
            var       found  = await NewClient(key).FindAccountAsync();
            var       again  = await NewClient(key).CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(found?.URL,           Is.EqualTo(opened.URL), $"onlyReturnExisting finds it: {Evidence}");
                Assert.That(again.URL,            Is.EqualTo(opened.URL), $"newAccount of the same key answers with it: {Evidence}");
                Assert.That(again.Created,        Is.False,               $"and says it was there: {Evidence}");
                Assert.That(Server.Accounts(),    Has.Count.EqualTo(1),   "one account at the PKI");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.3.1"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodAccountNone)]
        public async Task A_Key_Without_An_Account_Finds_None()
        {

            await StartPKIAsync();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(await NewClient().FindAccountAsync(), Is.Null,  Evidence);
                Assert.That(Server.Accounts(),                     Is.Empty, "and the PKI opened none");
            }

            AssertWire();

        }

        #endregion

        #region External account binding (RFC 8555, section 7.3.4)

        [Test, Property("RFC", "8555 §7.3.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodEABBound)]
        public async Task An_External_Account_Is_Bound()
        {

            await StartPKIAsync(new ACMEServerOptions(ExternalAccountRequired: true));

            var (kid, mac) = await Server.NewExternalAccountKeyAsync();
            var account    = await NewClient().CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true, EABKeyId: kid, EABHMACKey: RawBase64Url.Encode(mac));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(account.Status,                             Is.EqualTo("valid"), Evidence);
                Assert.That(Server.Accounts().Single().ExternalAccount, Is.EqualTo(kid),     "bound to the key of the binding, as the PKI keeps it");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.3.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodEABMissing)]
        public async Task Without_A_Binding_Hermod_Says_So_And_Sends_Nothing()
        {

            await StartPKIAsync(new ACMEServerOptions(ExternalAccountRequired: true));

            var refused = await Assert.ThrowsAsync<ACMEException>(() => NewClient().CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused?.Message,                              Does.Contain("external account binding"), Evidence);
                Assert.That(Wire.Exchanges.Where(e => e.Method == "POST"), Is.Empty,                                 $"no newAccount sent: {Evidence}");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.3.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodEABWrongMAC)]
        public async Task A_Binding_Of_A_Wrong_MAC_Is_Refused_As_unauthorized()
        {

            await StartPKIAsync(new ACMEServerOptions(ExternalAccountRequired: true));

            var (kid, _) = await Server.NewExternalAccountKeyAsync();
            var refused  = await Assert.ThrowsAsync<ACMEException>(() => NewClient().CreateAccountAsync([ "admin@acme.test" ], TermsOfServiceAgreed: true,
                                                                                                        EABKeyId: kid, EABHMACKey: RawBase64Url.Encode(RandomNumberGenerator.GetBytes(32))));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused?.Problem?.ShortType, Is.EqualTo("unauthorized"), $"{refused?.Problem}: {Evidence}");
                Assert.That(Server.Accounts(),           Is.Empty,                   "no account opened");
            }

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests: a key of a binding opens one account - once, and
        /// of eight clients at once one alone.
        /// </summary>
        [Test, Property("RFC", "8555 §7.3.4"), Property("Level", "—")]
        [Cell(InteropCells.HermodEABOnce)]
        public async Task A_Key_Of_A_Binding_Opens_One_Account_Of_Eight_At_Once()
        {

            await StartPKIAsync(new ACMEServerOptions(ExternalAccountRequired: true));

            var (kid, mac) = await Server.NewExternalAccountKeyAsync();
            var racers     = Enumerable.Range(0, 8).Select(_ => NewClient()).ToArray();
            var results    = await Task.WhenAll(racers.Select(async racer => {
                                 try
                                 {
                                     return (await racer.CreateAccountAsync(TermsOfServiceAgreed: true, EABKeyId: kid, EABHMACKey: RawBase64Url.Encode(mac))).Created ? "created" : "found";
                                 }
                                 catch (ACMEException e)
                                 {
                                     return e.Problem?.ShortType ?? e.Message;
                                 }
                             }));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(results.Count(result => result == "created"),                     Is.EqualTo(1),                     String.Join(", ", results));
                Assert.That(results.Where(result => result != "created"),                     Is.All.EqualTo("unauthorized"),    String.Join(", ", results));
                Assert.That(Server.Accounts().Count(account => account.ExternalAccount == kid), Is.EqualTo(1),                   "one account of the key at the PKI");
            }

            AssertWire();

        }

        #endregion


        #region http-01 and dns-01 (RFC 8555, sections 8.3 and 8.4; RFC 8738)

        [Test, Property("RFC", "8555 §8.3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodHttp01)]
        public async Task A_Name_By_http01()
        {

            await StartPKIAsync();

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), "Localhost");

            AssertIssued(certificate, [ Name ]);

            Assert.That(HTTP01.Open, Is.Zero, "the answers taken away again");

            AssertWire();

        }

        [Test, Property("RFC", "8555 §8.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodDns01)]
        public async Task A_Name_By_dns01()
        {

            await StartPKIAsync();

            var client      = await ClientWithAccountAsync();
            var certificate = await client.ObtainCertificateAsync([ ZoneName ], [ DNS01 ]);

            AssertIssued(certificate, [ ZoneName ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(DNS.QuestionsFor($"_acme-challenge.{ZoneName}"), Is.Not.Empty, "the PKI looked for the record, at the suite's name server");
                Assert.That(OpenTXT,                                         Is.Empty,     "the record taken away again");
            }

            AssertWire();

        }

        /// <summary>
        /// A wildcard and its base, both by dns-01 at the suite's name server -
        /// "localhost", the name of the bench's http-01, has no dns-01, as RFC
        /// 6761 keeps it from every name server.
        /// </summary>
        [Test, Property("RFC", "8555 §7.1.3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodWildcard)]
        public async Task A_Wildcard_And_Its_Base_By_dns01()
        {

            await StartPKIAsync();

            var client      = await ClientWithAccountAsync();
            var certificate = await client.ObtainCertificateAsync([ $"*.{ZoneName}", ZoneName ], [ DNS01 ]);

            AssertIssued(certificate, [ $"*.{ZoneName}", ZoneName ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(DNS.QuestionsFor($"_acme-challenge.{ZoneName}"), Is.Not.Empty, "the wildcard proven by dns-01");
                Assert.That(OpenTXT,                                         Is.Empty,     "the records taken away again");
            }

            AssertWire();

        }

        /// <summary>
        /// Sixteen names of one order by http-01: the PKI resolves each through
        /// its DNSClient, at the bench's name server (T-S5), to Hermod's
        /// responder.
        /// </summary>
        [Test, Property("RFC", "8555 §7.4, §8.3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodHttp01Sixteen)]
        public async Task Sixteen_Names_By_http01()
        {

            await StartPKIAsync();

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), [ .. BenchNames.Numbered ]);

            AssertIssued(certificate, [ .. BenchNames.Numbered ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(BenchNames.Numbered.Where(name => DNS.QuestionsFor(name).Count == 0), Is.Empty, "each name resolved at the suite's name server");
                Assert.That(HTTP01.Open,                                                          Is.Zero,  "the answers taken away again");
            }

            AssertWire();

        }

        /// <summary>
        /// tls-alpn-01 alone (RFC 8737), by Hermod's responder on a port of its
        /// own, which the PKI asks at - a name of the bench, and an address by
        /// its reverse name (RFC 8738, section 6).
        /// </summary>
        [TestCase(BenchNames.WWW)]
        [TestCase("127.0.0.1")]
        [Property("RFC", "8737 §3; 8738 §6"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodTlsAlpn01)]
        public async Task A_Name_And_An_Address_By_tls_alpn_01(String Identifier)
        {

            var port = ChallTestSrv.FreeTcpPort();

            await StartPKIAsync(new ACMEServerOptions(Challenges: [ "tls-alpn-01" ], TLSALPN01Port: port));

            await using var responder = new TLSALPN01ChallengeResponder(new IPEndPoint(IPAddress.Loopback, port));

            var certificate = await (await ClientWithAccountAsync()).ObtainCertificateAsync([ Identifier ], [ responder ]);

            AssertIssued(certificate, [ Identifier ]);

            Assert.That(responder.Answered, Is.GreaterThan(0), "the PKI shook hands with the responder");

            AssertWire();

        }

        /// <summary>
        /// tls-alpn-01 answered on the port of one of Hermod's own HTTPS servers
        /// (Hermod #472): a handshake of "acme-tls/1" goes to the responder,
        /// every other to the server - which still serves as ever.
        /// </summary>
        [Test, Property("RFC", "8737 §3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodTlsAlpn01Server)]
        public async Task A_Name_By_tls_alpn_01_On_The_Port_Of_Hermods_HTTPS_Server()
        {

            using var serverCertificate = SelfSignedServerCertificate.Create();

            var https               = await HTTPServer.StartNew(ServerCertificateSelector: (tcpServer, tcpClient) => serverCertificate);

            try
            {

                await using var responder = TLSALPN01ChallengeResponder.WithoutListener();
                https.TLSALPN01Responder  = responder;

                await StartPKIAsync(new ACMEServerOptions(Challenges: [ "tls-alpn-01" ], TLSALPN01Port: https.TCPPort.ToUInt16()));

                var certificate = await (await ClientWithAccountAsync()).ObtainCertificateAsync([ BenchNames.WWW ], [ responder ]);

                AssertIssued(certificate, [ BenchNames.WWW ]);

                Assert.That(responder.Answered, Is.GreaterThan(0), "the PKI shook hands with the HTTPS server's responder");

                AssertWire();

            }
            finally
            {
                await https.DisposeAsync();
            }

        }

        /// <summary>
        /// tls-alpn-01 answered on the port of one of Hermod's own WebSocket
        /// servers (Hermod #474): a handshake of "acme-tls/1" goes to the
        /// responder the server was given - the server's and its listener's.
        /// </summary>
        [Test, Property("RFC", "8737 §3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodTlsAlpn01WebSocket)]
        public async Task A_Name_By_tls_alpn_01_On_The_Port_Of_Hermods_WebSocket_Server()
        {

            using var       serverCertificate = SelfSignedServerCertificate.Create();
            await using var responder         = TLSALPN01ChallengeResponder.WithoutListener();
            await using var webSocket         = new WebSocketServer(IPAddress:                  IPv4Address.Localhost,
                                                                    HTTPPort:                   IPPort.Zero,
                                                                    RequireAuthentication:      false,
                                                                    ServerCertificateSelector:  (tcpServer, tcpClient) => serverCertificate,
                                                                    AutoStart:                  true) {
                                                    TLSALPN01Responder = responder
                                                };

            await StartPKIAsync(new ACMEServerOptions(Challenges: [ "tls-alpn-01" ], TLSALPN01Port: webSocket.IPPort.ToUInt16()));

            var certificate = await (await ClientWithAccountAsync()).ObtainCertificateAsync([ BenchNames.WWW ], [ responder ]);

            AssertIssued(certificate, [ BenchNames.WWW ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(responder.Answered,                         Is.GreaterThan(0),      "the PKI shook hands with the WebSocket server's responder");
                Assert.That(webSocket.TCPListener.TLSALPN01Responder,   Is.SameAs(responder),   "the responder is its listener's");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8738 §3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodIPv4)]
        public async Task An_IPv4_Address_By_http01()
        {

            await StartPKIAsync();

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), "127.0.0.1");

            AssertIssued(certificate, [ "127.0.0.1" ]);

            AssertWire();

        }

        [Test, Property("RFC", "8738 §3"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodIPv6)]
        public async Task An_IPv6_Address_By_http01()
        {

            Assume.That(Port80v6, Is.Not.Null, "no Hermod HTTP server at [::1]");

            await StartPKIAsync();

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), "::1");

            AssertIssued(certificate, [ "::1" ]);

            AssertWire();

        }

        [TestCase(ACMEKeyType.ECDSA_P256, "EC",  256)]
        [TestCase(ACMEKeyType.ECDSA_P384, "EC",  384)]
        [TestCase(ACMEKeyType.RSA_2048,   "RSA", 2048)]
        [TestCase(ACMEKeyType.RSA_4096,   "RSA", 4096)]
        [Property("RFC", "8555 §7.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodCertificateKeys)]
        public async Task Every_Kind_Of_Certificate_Key(ACMEKeyType KeyType, String Algorithm, Int32 Size)
        {

            await StartPKIAsync();

            var certificate = await (await ClientWithAccountAsync()).ObtainCertificateAsync([ Name ], Responders, KeyType);

            AssertIssued(certificate, [ Name ], Algorithm, Size);

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.1.3"), Property("Level", "MAY")]
        [Cell(InteropCells.HermodAuthzReuse)]
        public async Task A_Reused_Authorization_Is_Not_Proven_Again()
        {

            await StartPKIAsync();

            var client = await ClientWithAccountAsync();

            await ObtainAsync(client, Name);
            var before = ChallengesAnswered;

            var second = await ObtainAsync(client, Name);

            AssertIssued(second, [ Name ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(before,             Is.Positive,         $"the first proven: {Evidence}");
                Assert.That(ChallengesAnswered, Is.EqualTo(before),  $"no challenge answered for the valid authorization the PKI reused: {Evidence}");
            }

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests: a dns-01 no one answers leaves the order invalid,
        /// Hermod says which record it was, and nothing is issued.
        /// </summary>
        [Test, Property("RFC", "8555 §7.1.6, §8.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodUnanswered)]
        public async Task A_Challenge_Not_Answered_Leaves_The_Order_invalid()
        {

            await StartPKIAsync();

            var client  = await ClientWithAccountAsync();
            var silent  = new DNS01ChallengeResponder(Publish: (_, _, _) => Task.CompletedTask, Withdraw: (_, _, _) => Task.CompletedTask);
            var refused = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync([ "nothing.acme.test" ], [ silent ]));

            var orderURL = Wire.Exchanges.First(exchange => exchange.Method == "POST" && exchange.Status == 201 && exchange.ResponseBody.Contains("\"finalize\"", StringComparison.Ordinal)).Location!;
            var authz    = Wire.Exchanges.Last(exchange => exchange.Status == 200 && exchange.ResponseBody.Contains("\"challenges\"", StringComparison.Ordinal));
            var order    = await client.GetOrderAsync(new Uri(orderURL));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused?.Message,                                                   Does.Contain("_acme-challenge.nothing.acme.test"), $"Hermod names the record: {refused}");
                Assert.That(JsonNode.Parse(authz.ResponseBody)?["status"]?.GetValue<String>(),  Is.EqualTo("invalid"),                            $"the authorization invalid (RFC 8555, section 7.1.6): {authz.ResponseBody}");
                Assert.That(order.Status,                                                       Is.EqualTo("invalid"),                            $"and so the order: {Evidence}");
                Assert.That(Server.Issued(),                                                    Is.Empty,                                          "nothing issued");
            }

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests: only the names an administrator allows are
        /// ordered; the others are rejectedIdentifier (RFC 8555, section 6.7).
        /// </summary>
        [Test, Property("RFC", "8555 §6.7, §7.4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodRefusedName)]
        public async Task Only_The_Names_Allowed_Are_Ordered()
        {

            await StartPKIAsync(new ACMEServerOptions(AllowedNames: [ "lab.acme.test", "127.0.0.0/8" ]));

            var client  = await ClientWithAccountAsync();

            var name    = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("www.example.com") ]));
            var address = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("10.0.0.1") ]));
            var order   = await client.NewOrderAsync([ ACMEIdentifier.From("cs1.lab.acme.test"), ACMEIdentifier.From("127.0.0.2") ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(name?.Problem?.ShortType,    Is.EqualTo("rejectedIdentifier"), $"{name?.Problem}");
                Assert.That(address?.Problem?.ShortType, Is.EqualTo("rejectedIdentifier"), $"{address?.Problem}");
                Assert.That(order.Status,                Is.EqualTo("pending"),             Evidence);
            }

            AssertWire();

        }

        #endregion


        #region Revocation (RFC 8555, section 7.6)

        [Test, Property("RFC", "8555 §7.6"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodRevocation)]
        public async Task A_Revocation_With_A_Reason_Is_In_The_CRL()
        {

            await StartPKIAsync();

            var client      = await ClientWithAccountAsync();
            var certificate = await ObtainAsync(client, Name);

            await client.RevokeCertificateAsync(certificate.Certificate, Reason: 4);

            var crl         = CRLOf(certificate);
            var serial      = RawCRL.SerialOf(certificate.Certificate);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(crl.Entries.Keys,                      Does.Contain(serial), $"in the PKI's CRL: {String.Join(", ", crl.Entries.Keys)}");
                Assert.That(crl.Entries.GetValueOrDefault(serial), Is.EqualTo(4),        "superseded, the reason Hermod sent");
            }

            AssertWire();

        }

        [Test, Property("RFC", "8555 §7.6"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodAlreadyRevoked)]
        public async Task A_Certificate_Revoked_Again_Is_alreadyRevoked()
        {

            await StartPKIAsync();

            var client      = await ClientWithAccountAsync();
            var certificate = await ObtainAsync(client, Name);

            await client.RevokeCertificateAsync(certificate.Certificate);

            var refused     = await Assert.ThrowsAsync<ACMEException>(() => client.RevokeCertificateAsync(certificate.Certificate));

            Assert.That(refused?.Problem?.ShortType, Is.EqualTo("alreadyRevoked"), $"{refused?.Problem}: {Evidence}");

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests: an account that proved none of the names revokes
        /// nothing (RFC 8555, section 7.6: "the account ... holds authorizations
        /// for all of the identifiers in the certificate").
        /// </summary>
        [Test, Property("RFC", "8555 §7.6"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodRevokedByOther)]
        public async Task A_Stranger_Revokes_Nothing()
        {

            await StartPKIAsync();

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), Name);
            var stranger    = await ClientWithAccountAsync();
            var refused     = await Assert.ThrowsAsync<ACMEException>(() => stranger.RevokeCertificateAsync(certificate.Certificate));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused?.Problem?.ShortType,                      Is.EqualTo("unauthorized"), $"{refused?.Problem}: {Evidence}");
                Assert.That(CRLOf(certificate).Entries.Keys,                  Does.Not.Contain(RawCRL.SerialOf(certificate.Certificate)), "not in the CRL");
            }

            AssertWire();

        }

        #endregion


        #region ARI (RFC 9773)

        [Test, Property("RFC", "9773 §4.2"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodARIWindow)]
        public async Task The_Renewal_Window_Lies_In_The_Certificates_Lifetime()
        {

            await StartPKIAsync();

            var client      = await ClientWithAccountAsync();
            var certificate = await ObtainAsync(client, Name);
            var window      = await client.GetRenewalInfoAsync(certificate.Certificate);
            var asked       = Wire.Exchanges.Last(exchange => exchange.Method == "GET").URL.OriginalString;

            Assert.That(window, Is.Not.Null, $"the PKI's directory has renewalInfo: {Evidence}");

            using (Assert.EnterMultipleScope())
            {
                Assert.That(asked,         Does.EndWith("/" + RawARI.CertificateId(certificate.Certificate.RawData)), "asked for by RawACME's identifier of the certificate (RFC 9773, section 4.1)");
                Assert.That(window!.Start, Is.LessThan(window.End),                         $"{window}");
                Assert.That(window.Start,  Is.GreaterThanOrEqualTo(certificate.NotBefore),  $"{window}");
                Assert.That(window.End,    Is.LessThanOrEqualTo(certificate.NotAfter),      $"{window}");
            }

            AssertWire();

        }

        [Test, Property("RFC", "9773 §5"), Property("Level", "SHOULD")]
        [Cell(InteropCells.HermodARIReplaces)]
        public async Task A_Renewal_Says_What_It_Replaces()
        {

            await StartPKIAsync();

            var client   = await ClientWithAccountAsync();
            var first    = await ObtainAsync(client, Name);
            var renewed  = await client.ObtainCertificateAsync([ Name ], Responders, Replacing: first.Certificate);

            var orders   = Wire.Exchanges.Where(exchange => exchange.Method == "POST" && exchange.Status == 201 && exchange.ResponseBody.Contains("\"identifiers\"", StringComparison.Ordinal)).ToArray();
            var sent     = orders.Select(order => JsonNode.Parse(RawJWS.ParseFlattened(order.RequestBody).PayloadJSON)?["replaces"]?.GetValue<String>()).ToArray();
            var said     = orders.Select(order => JsonNode.Parse(order.ResponseBody)?["replaces"]?.GetValue<String>()).ToArray();
            var id       = RawARI.CertificateId(first.Certificate.RawData);

            AssertIssued(renewed, [ Name ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(sent,                                                                     Does.Contain(id), $"the second order names the first certificate by RawACME's ARI identifier: {Evidence}");
                Assert.That(said,                                                                     Does.Contain(id), "and the PKI's order says so (RFC 9773, section 5)");
                Assert.That(Server.Issued().Single(issued => issued.DER.SequenceEqual(renewed.Certificate.RawData)).Replaces, Is.EqualTo(id), "as the PKI keeps it");
            }

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests: a certificate is replaced once - a second order
        /// replacing it is alreadyReplaced (RFC 9773, section 5).
        /// </summary>
        [Test, Property("RFC", "9773 §5"), Property("Level", "SHOULD")]
        [Cell(InteropCells.HermodReplacedOnce)]
        public async Task A_Certificate_Is_Replaced_Once()
        {

            await StartPKIAsync();

            var client  = await ClientWithAccountAsync();
            var first   = await ObtainAsync(client, Name);

            await client.ObtainCertificateAsync([ Name ], Responders, Replacing: first.Certificate);

            var refused = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From(Name) ],
                                                                                             Replaces: ACMEClient.CertificateIdentifier(first.Certificate)));

            Assert.That(refused?.Problem?.ShortType, Is.EqualTo("alreadyReplaced"), $"{refused?.Problem}: {Evidence}");

            AssertWire();

        }

        #endregion


        #region Profiles (draft-ietf-acme-profiles)

        [Test, Property("RFC", "draft-ietf-acme-profiles §4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodProfileIssued)]
        public async Task A_Profile_Is_Asked_For_And_Issued()
        {

            await StartPKIAsync(new ACMEServerOptions(Profiles: new Dictionary<String, Int32> { ["shortlived"] = 7 }));

            var client      = await ClientWithAccountAsync();
            var directory   = await client.GetDirectoryAsync();
            var certificate = await client.ObtainCertificateAsync([ Name ], Responders, Profile: "shortlived");

            AssertIssued(certificate, [ Name ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(directory.Profiles.Keys,                      Does.Contain("shortlived"),                             "the PKI advertises it");
                Assert.That(certificate.NotAfter - certificate.NotBefore, Is.EqualTo(TimeSpan.FromDays(7)).Within(TimeSpan.FromDays(1)), "seven days, as the profile has it");
            }

            AssertWire();

        }

        [Test, Property("RFC", "draft-ietf-acme-profiles §4"), Property("Level", "MUST")]
        [Cell(InteropCells.HermodProfileUnknown)]
        public async Task An_Unknown_Profile_Is_invalidProfile()
        {

            await StartPKIAsync(new ACMEServerOptions(Profiles: new Dictionary<String, Int32> { ["shortlived"] = 7 }));

            var client  = await ClientWithAccountAsync(AllowUnadvertisedProfiles: true);
            var refused = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync([ Name ], Responders, Profile: "longlived"));

            Assert.That(refused?.Problem?.ShortType, Is.EqualTo("invalidProfile"), $"{refused?.Problem}: {Evidence}");

            AssertWire();

        }

        [Test, Property("RFC", "draft-ietf-acme-profiles §4"), Property("Level", "SHOULD NOT")]
        [Cell(InteropCells.HermodProfileUnadvertised)]
        public async Task No_Profile_The_PKI_Does_Not_Advertise_Is_Asked_For()
        {

            await StartPKIAsync(new ACMEServerOptions(Profiles: new Dictionary<String, Int32> { ["shortlived"] = 7 }));

            var client = await ClientWithAccountAsync();

            try
            {
                await client.ObtainCertificateAsync([ Name ], Responders, Profile: "longlived");
            }
            catch (Exception e) when (e is ACMEException or ArgumentException) { }

            var asked = Wire.Exchanges.Where(exchange => exchange.Method == "POST" && RawJWS.ParseFlattened(exchange.RequestBody).PayloadJSON is { Length: > 0 } payload &&
                                                         JsonNode.Parse(payload)?["profile"] is not null).ToArray();

            Assert.That(asked, Is.Empty, $"the PKI advertises shortlived alone: {Evidence}");

            AssertWire();

        }

        /// <summary>
        /// The PKI's ACMETests, S-20: a PKI of one profile and no default gives
        /// an order that names none that profile.
        /// </summary>
        [Test, Property("RFC", "draft-ietf-acme-profiles §4"), Property("Level", "SHOULD")]
        [Cell(InteropCells.HermodProfileTheOne)]
        public async Task An_Order_Without_A_Profile_Gets_The_One_There_Is()
        {

            await StartPKIAsync(new ACMEServerOptions(Profiles: new Dictionary<String, Int32> { ["shortlived"] = 7 }, DefaultProfile: false));

            var certificate = await ObtainAsync(await ClientWithAccountAsync(), Name);
            var order       = Wire.Exchanges.First(exchange => exchange.Method == "POST" && exchange.Status == 201 && exchange.ResponseBody.Contains("\"finalize\"", StringComparison.Ordinal));

            AssertIssued(certificate, [ Name ]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(JsonNode.Parse(order.ResponseBody)?["profile"]?.GetValue<String>(), Is.EqualTo("shortlived"), order.ResponseBody);
                Assert.That(certificate.NotAfter - certificate.NotBefore,                     Is.EqualTo(TimeSpan.FromDays(7)).Within(TimeSpan.FromDays(1)), "signed as the one profile");
            }

            AssertWire();

        }

        #endregion


        #region The certificate manager

        [Test, Property("Level", "—")]
        [Cell(InteropCells.ManagerFiles)]
        public async Task The_Manager_Keeps_A_Certificate_In_Files()
        {

            await StartPKIAsync();

            var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"pkiconformance-manager-{Guid.NewGuid():N}")).FullName;

            try
            {

                await using var manager = new ACMECertificateManager(await ClientWithAccountAsync(), [ Name ], Responders, Directory: directory);

                Assert.That(await manager.StartAsync(), Is.True, $"{manager.LastError}: {Evidence}");

                var kept = ACMECertificate.FromPem(File.ReadAllText(manager.FullChainPath!), File.ReadAllText(manager.PrivateKeyPath!));

                AssertIssued(kept, [ Name ]);

                using (Assert.EnterMultipleScope())
                {
                    Assert.That(kept.Certificate.Thumbprint, Is.EqualTo(manager.Certificate!.Certificate.Thumbprint), "the files hold the certificate presented");
                    if (!OperatingSystem.IsWindows())
                        Assert.That(File.GetUnixFileMode(manager.PrivateKeyPath!), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite), "privkey.pem readable by its owner alone");
                }

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

            AssertWire();

        }

        [Test, Property("RFC", "9773 §4.2"), Property("Level", "SHOULD")]
        [Cell(InteropCells.ManagerRenewsByARI)]
        public async Task The_Manager_Renews_When_The_PKIs_Window_Is_Due()
        {

            await StartPKIAsync();

            var client = await ClientWithAccountAsync();

            await using var manager = new ACMECertificateManager(client, [ Name ], Responders);

            Assert.That(await manager.StartAsync(), Is.True, $"{manager.LastError}: {Evidence}");

            var first  = manager.Certificate!;

            // Revoked, a certificate is due at once - the PKI says so by its window.
            await client.RevokeCertificateAsync(first.Certificate, Reason: 1);

            var window = await client.GetRenewalInfoAsync(first.Certificate);
            var due    = await manager.WhenDueAsync();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(window?.End, Is.LessThan(DateTimeOffset.UtcNow),          $"the PKI moves the window of a revoked certificate into the past: {window}");
                Assert.That(due,         Is.LessThanOrEqualTo(DateTimeOffset.UtcNow), $"the manager takes the window: {window}");
            }

            AssertWire();

        }

        #endregion

    }

}
