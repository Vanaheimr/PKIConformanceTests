using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;

using PKIConformance.Core;
using PKIConformance.Core.RawACME;
using PKIConformance.Core.Scripted;

namespace PKIConformance.ACME.Client.Tests
{

    /// <summary>
    /// RFC 8555, sections 7.5 and 8: winning the authorizations of an order -
    /// which challenge, the answer in place (<i>"keyAuthorization = token || '.' ||
    /// base64url(Thumbprint(accountKey))"</i>, section 8.1), the server told,
    /// and the answer taken away again: <i>"The client SHOULD de-provision the
    /// resource provisioned for this challenge once the challenge is
    /// complete"</i> (sections 8.3, 8.4).
    /// </summary>
    /// <remarks>
    /// The responders are Hermod's own: http-01 from a Hermod HTTP server, dns-01
    /// into the zone of the bench. What judges them is the server, by RawACME.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8555 §7.5, §8")]
    public class AuthorizationTests : ClientFixture
    {

        private async Task<HttpResponseMessage> Port80GetAsync(String Path)
        {
            using var http = new HttpClient();
            return await http.GetAsync($"http://127.0.0.1:{Port80.TCPPort.ToUInt16()}{Path}");
        }


        /// <summary>
        /// Section 8.3: <i>"The server ... verifies that the body of the response
        /// is a well-formed key authorization"</i> - the answer at the token's
        /// path is the key authorization RawACME computes of the token and the
        /// account key.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §8.1, §8.3")]
        [Property("Level", "MUST")]
        public async Task The_http01_Answer_Is_The_Key_Authorization()
        {

            var client = await ClientWithAccountAsync();
            await client.ObtainCertificateAsync([ Name ], [ HTTP01 ]);

            var validation = Server.Validations.Single();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(validation.Challenge.Type, Is.EqualTo("http-01"));
                Assert.That(validation.Valid,          Is.True, validation.Detail);
            }

        }

        /// <summary>
        /// Section 8.4: <i>"the client constructs the validation domain name by
        /// prepending the label "_acme-challenge" to the domain name being
        /// validated, then provisions a TXT record with the digest value under
        /// that name"</i> - for a wildcard the base name (section 7.1.3), the
        /// digest of RawACME.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §8.4, §7.1.3")]
        [Property("Level", "MUST")]
        public async Task The_dns01_Record_Is_The_Digest_At_The_Validation_Name()
        {

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client, "*.acme.test");

            var challenge = Server.Authorizations.Single().Challenges.Single(candidate => candidate.Type == "dns-01");
            var expected  = RawChallenge.DNS01Value(RawChallenge.KeyAuthorization(challenge.Token, Server.Accounts.Single().Key));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(ZoneChanges.Where(change => change.What == "publish").Select(change => (change.Name, change.Value)),
                            Is.EqualTo(new[] { ("_acme-challenge.acme.test", expected) }));
                Assert.That(Server.Validations.Single().Valid, Is.True, Server.Validations.Single().Detail);
            }

        }

        /// <summary>
        /// RFC 8738, section 7: <i>"The "dns-01" challenge MUST NOT be used to
        /// validate IP identifiers"</i> - an address is proven by http-01, and
        /// nothing is written into a zone for it.
        /// </summary>
        [Test]
        [Property("RFC", "8738 §7")]
        [Property("Level", "MUST NOT")]
        public async Task An_Address_Is_Proven_By_http01()
        {

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client, "127.0.0.1");

            using (Assert.EnterMultipleScope())
            {
                Assert.That(Server.Validations.Select(validation => validation.Challenge.Type), Is.EqualTo(new[] { "http-01" }));
                Assert.That(ZoneChanges, Is.Empty);
            }

        }

        /// <summary>
        /// Sections 8.3 and 8.4: <i>"The client SHOULD de-provision the resource
        /// provisioned for this challenge once the challenge is complete, i.e.,
        /// once the "status" field of the challenge has the value "valid" or
        /// "invalid"."</i> - after a certificate, and after a failure.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        [Property("RFC", "8555 §8.3, §8.4")]
        [Property("Level", "SHOULD")]
        public async Task The_Answers_Are_Taken_Away_Once_The_Challenges_Are_Done(Boolean Valid)
        {

            var client = await ClientWithAccountAsync();

            if (!Valid)
                Server.Validate = (_, _) => Task.FromResult((false, "no"));

            try
            {
                await ObtainAsync(client, "www.acme.test", "*.acme.test");
            }
            catch (ACMEException) when (!Valid) { }

            var http01  = Server.Authorizations.SelectMany(authz => authz.Challenges).Where(challenge => challenge.Type == "http-01" && challenge.RespondedAt is not null).ToArray();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(HTTP01.Open,                                         Is.Zero, "http-01 answers left open");
                Assert.That(Server.Zone.Values.SelectMany(values => values.Keys), Is.Empty, "TXT records left in the zone");
                foreach (var challenge in http01)
                    Assert.That((Int32) (await Port80GetAsync(RawChallenge.HTTP01Path(challenge.Token))).StatusCode, Is.EqualTo(404), $"the token {challenge.Token} is still served");
            }

        }

        /// <summary>
        /// Section 7.5.1: <i>"If the client's response is invalid for any reason
        /// or does not provide the server with appropriate information to validate
        /// the challenge, then the server MUST return an HTTP error. On receiving
        /// such an error, the client SHOULD undo any actions that have been taken
        /// to fulfill the challenge"</i>.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.5.1")]
        [Property("Level", "SHOULD")]
        public async Task An_Error_Answer_To_The_Challenge_Response_Undoes_The_Answer()
        {

            var client = await ClientWithAccountAsync();

            Server.Before = request => request.Resource == "challenge" && !request.PostAsGet
                                           ? ScriptedAnswer.Problem(400, "malformed", "The bench does not take this response.")
                                           : null;

            await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client, "www.acme.test", "*.acme.test"));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(HTTP01.Open,                                          Is.Zero);
                Assert.That(Server.Zone.Values.SelectMany(values => values.Keys), Is.Empty);
            }

        }

        /// <summary>
        /// An authorization of an order that is won already - <i>"valid"</i>, by
        /// an earlier order of the account - is not proven again: one name of two
        /// is.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.3, §7.5")]
        [Property("Level", "SHOULD")]
        public async Task A_Valid_Authorization_Is_Not_Proven_Again()
        {

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client, "a.acme.test");

            var before = Server.Requests.Count;
            await ObtainAsync(client, "a.acme.test", "b.acme.test");

            var responded = Server.Requests.Skip(before).Where(request => request.Resource == "challenge" && !request.PostAsGet).ToArray();

            Assert.That(responded.Select(request => Server.Authorizations.Single(authz => authz.Challenges.Any(challenge => challenge.Id == request.ResourceId)).Identifier.Value),
                        Is.EqualTo(new[] { "b.acme.test" }), Log);

        }

        /// <summary>
        /// Section 7.1.6: an authorization that is <i>"deactivated"</i>,
        /// <i>"expired"</i>, <i>"revoked"</i> or <i>"invalid"</i> cannot be won
        /// any more - a clear error that names it, and no challenge answered.
        /// </summary>
        [TestCase("deactivated")]
        [TestCase("expired")]
        [TestCase("revoked")]
        [TestCase("invalid")]
        [Property("RFC", "8555 §7.1.6")]
        [Property("Level", "MUST")]
        public async Task An_Authorization_That_Cannot_Be_Won_Is_A_Clear_Error(String Status)
        {

            var client = await ClientWithAccountAsync();

            Server.After = (request, answer) => request.Resource == "authz"
                                                    ? answer.MapJSON(authz => authz["status"] = Status)
                                                    : answer;

            var refused = await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused!.Message,                                                       Does.Contain(Status).And.Contain(Name), refused.Message);
                Assert.That(Server.RequestsOf("challenge").Where(request => !request.PostAsGet),    Is.Empty, Log);
            }

        }

        /// <summary>
        /// Section 7.1.4: <i>"challenges (required, array of objects): For pending
        /// authorizations, the challenges that the client can fulfill in order to
        /// prove possession of the identifier"</i> - challenges of types the
        /// client does not know, with members it does not know, are passed over,
        /// and one it knows is taken.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.4, §8")]
        [Property("Level", "MUST")]
        public async Task Challenges_Of_Unknown_Types_Are_Passed_Over()
        {

            Server.ChallengeTypes = (identifier, wildcard) => [ "tls-alpn-01", "dns-account-01", "x-future-01", .. ScriptedACMEServer.DefaultChallengeTypes(identifier, wildcard) ];
            Server.After          = (request, answer) => request.Resource == "authz"
                                                             ? answer.MapJSON(authz => {
                                                                   foreach (var challenge in authz["challenges"]!.AsArray().OfType<JsonObject>().Where(challenge => challenge["type"]?.GetValue<String>() == "x-future-01"))
                                                                   {
                                                                       challenge["future"]   = new JsonObject { ["nested"] = new JsonArray(1, 2, 3) };
                                                                       challenge["required"] = true;
                                                                   }
                                                               })
                                                             : answer;

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client);

            Assert.That(Server.Validations.Select(validation => validation.Challenge.Type), Is.EqualTo(new[] { "http-01" }), Log);

        }

        /// <summary>
        /// Section 7.1.4: <i>"A client should attempt to fulfill one of these
        /// challenges, and a server should consider any one of the challenges
        /// sufficient to make the authorization valid."</i> - of two challenges of
        /// one type, each of a token of its own: the certificate, and every
        /// challenge the client says it answered was answered with its own token.
        /// </summary>
        /// <remarks>
        /// An interpretation: RFC 8555 does not forbid two challenges of one type.
        /// A client that keys its answers by type serves one token and tells the
        /// server of the other.
        /// </remarks>
        [TestCase("127.0.0.1")]
        [TestCase("www.acme.test")]
        [Property("RFC", "8555 §7.1.4")]
        [Property("Level", "—")]
        public async Task Of_Two_Challenges_Of_One_Type_Each_Is_Answered_With_Its_Own_Token(String Identifier)
        {

            Server.ChallengeTypes = (_, _) => [ "http-01", "http-01" ];

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client, Identifier);

            var told   = Server.Authorizations.Single().Challenges.Where(challenge => challenge.RespondedAt is not null).ToArray();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(Server.Certificates,                                     Is.Not.Empty,     Log);
                Assert.That(told,                                                    Is.Not.Empty,     Log);
                Assert.That(Server.Validations.Select(validation => validation.Valid), Is.All.True,    String.Join("; ", Server.Validations.Select(validation => validation.Detail)));
            }

        }

        /// <summary>
        /// A wildcard with only an http-01 responder: nothing here can prove it
        /// (section 7.1.3: dns-01 only), and the error says so - and what the
        /// server offered.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.1.3")]
        [Property("Level", "SHOULD")]
        public async Task A_Wildcard_Without_A_dns01_Responder_Is_A_Clear_Error()
        {

            var client  = await ClientWithAccountAsync();
            var refused = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync([ "*.acme.test" ], [ HTTP01 ]));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(refused!.Message,                                                    Does.Contain("dns-01"), refused.Message);
                Assert.That(Server.RequestsOf("challenge").Where(request => !request.PostAsGet), Is.Empty, Log);
            }

        }

        /// <summary>
        /// Section 8.3: the token <i>"MUST NOT contain any characters outside the
        /// base64url alphabet"</i> - a server's mistake that a client's web
        /// server does not make worse: a token of "../" serves nothing outside
        /// /.well-known/acme-challenge/.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §8.3")]
        [Property("Level", "SHOULD")]
        public async Task A_Token_With_Dot_Segments_Is_Served_Nowhere_Else()
        {

            Server.TokenFor  = _ => "../../outside";
            Server.Validate  = async (challenge, keyAuthorization) => {
                                   foreach (var path in new[] { "/outside", "/.well-known/outside", "/.well-known/acme-challenge/outside" })
                                   {
                                       var answer = await Port80GetAsync(path);
                                       if (answer.IsSuccessStatusCode && (await answer.Content.ReadAsStringAsync()).Contains(keyAuthorization))
                                           return (false, $"{path} serves the key authorization");
                                   }
                                   return (true, "served nowhere else");
                               };

            var client = await ClientWithAccountAsync();

            try
            {
                await client.ObtainCertificateAsync([ Name ], [ HTTP01 ]);
            }
            catch (ACMEException) { }

            Assert.That(Server.Validations.Select(validation => validation.Detail), Has.None.Contains("serves the key authorization"), Log);

        }


        #region Deactivation (T-C4)

        /// <summary>
        /// Section 7.5.2, <i>"the client can deactivate an authorization by
        /// sending a POST request to the authorization URL ... with the "status"
        /// field set to "deactivated""</i>. Was ToDo T-C4, done in Hermod #449.
        /// </summary>
        [Test]
        [Property("RFC", "8555 §7.5.2")]
        [Property("Level", "MAY")]
        public async Task An_Authorization_Is_Deactivated()
        {

            var client = await ClientWithAccountAsync();
            await ObtainAsync(client);

            await client.DeactivateAuthorizationAsync(new Uri(Server.Authorizations.Single().URL));

            Assert.That(Server.Authorizations.Single().Status, Is.EqualTo("deactivated"), Log);

        }

        #endregion

        #region tls-alpn-01 (RFC 8737)

        /// <summary>
        /// What a validator of tls-alpn-01 sees at the responder: the protocol
        /// negotiated, and the certificate shown.
        /// </summary>
        private sealed record ALPNSeen(String Protocol, X509Certificate2? Certificate);

        /// <summary>
        /// A handshake as RFC 8737, section 3, has the server make it: ALPN
        /// "acme-tls/1" alone, SNI the name of the identifier - any certificate
        /// taken, as it is self-signed by design.
        /// </summary>
        private static async Task<ALPNSeen> HandshakeAsync(IPEndPoint EndPoint, String ServerName)
        {

            X509Certificate2? shown = null;

            using var tcp = new TcpClient(EndPoint.AddressFamily);
            await tcp.ConnectAsync(EndPoint.Address, EndPoint.Port);

            await using var tls = new SslStream(tcp.GetStream(), false, (_, certificate, _, _) => {
                                      shown = certificate is null ? null : new X509Certificate2(certificate);
                                      return true;
                                  });

            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                      TargetHost            = ServerName,
                      ApplicationProtocols  = [ new SslApplicationProtocol("acme-tls/1") ]
                  });

            return new ALPNSeen(tls.NegotiatedApplicationProtocol.ToString(), shown);

        }

        /// <summary>
        /// The names of the subjectAltName, each as "dns:..." or "ip:...".
        /// </summary>
        private static IReadOnlyList<String> SubjectAltNamesOf(X509Certificate2 Certificate)
        {

            var extension = Certificate.Extensions["2.5.29.17"];

            if (extension is null)
                return [];

            var names     = new List<String>();
            var sequence  = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();

            while (sequence.HasData)
            {

                var tag = sequence.PeekTag();

                if      (tag == new Asn1Tag(TagClass.ContextSpecific, 2))
                    names.Add("dns:" + sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag));

                else if (tag == new Asn1Tag(TagClass.ContextSpecific, 7))
                    names.Add("ip:"  + new IPAddress(sequence.ReadOctetString(tag)));

                else
                    names.Add("other:" + Convert.ToHexString(sequence.ReadEncodedValue().Span));

            }

            return names;

        }

        /// <summary>
        /// RFC 8737, section 3: <i>"The client prepares for validation by
        /// constructing a self-signed certificate that MUST contain an
        /// acmeIdentifier extension and a subjectAlternativeName extension
        /// [RFC5280]. The subjectAlternativeName extension MUST contain a single
        /// dNSName entry where the value is the domain name being validated. The
        /// acmeIdentifier extension MUST contain the SHA-256 digest [FIPS180-4]
        /// of the key authorization [RFC8555] for the challenge. The
        /// acmeIdentifier extension MUST be critical"</i> - and shown in a
        /// handshake of ALPN "acme-tls/1" and SNI of that name. For an address,
        /// RFC 8738, section 6: the SNI is its reverse name, the subjectAltName
        /// a single iPAddress. Was ToDo T-C10, done in Hermod #456.
        /// </summary>
        /// <remarks>
        /// The suite is the validator here: Hermod's responder, on a port of
        /// the loopback of its own, is asked as RFC 8737 has the server ask.
        /// </remarks>
        [TestCase("dns", "www.acme.test", "www.acme.test",           "dns:www.acme.test")]
        [TestCase("ip",  "127.0.0.1",     "1.0.0.127.in-addr.arpa",  "ip:127.0.0.1")]
        [Property("RFC", "8737 §3; 8738 §6")]
        [Property("Level", "MUST")]
        public async Task The_tls_alpn_01_Certificate_Is_Of_The_Key_Authorization(String Type, String Value, String ServerName, String SubjectAltName)
        {

            var keyAuthorization  = $"{Guid.NewGuid():N}.{Guid.NewGuid():N}";
            var challenge         = new ACMEChallengeTask(new ACMEIdentifier(Type, Value), false, "tls-alpn-01", Guid.NewGuid().ToString("N"), keyAuthorization);

            await using var responder = new TLSALPN01ChallengeResponder(new IPEndPoint(IPAddress.Loopback, 0));

            await responder.PrepareAsync(challenge, CancellationToken.None);

            var seen              = await HandshakeAsync(responder.LocalEndPoint!, ServerName);
            var acmeIdentifier    = seen.Certificate?.Extensions["1.3.6.1.5.5.7.1.31"];

            await responder.CleanUpAsync(challenge, CancellationToken.None);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(TLSALPN01ChallengeResponder.ServerNameOf(challenge.Identifier), Is.EqualTo(ServerName),                       "the server name of the identifier");
                Assert.That(seen.Protocol,                                                  Is.EqualTo("acme-tls/1"),                     "the protocol negotiated");
                Assert.That(seen.Certificate,                                               Is.Not.Null,                                  "a certificate shown");
                Assert.That(seen.Certificate?.SubjectName.RawData,                          Is.EqualTo(seen.Certificate?.IssuerName.RawData), "self-signed");
                Assert.That(seen.Certificate is null ? null : SubjectAltNamesOf(seen.Certificate),
                                                                                            Is.EqualTo(new[] { SubjectAltName }),         "a single name of the identifier");
                Assert.That(acmeIdentifier,                                                 Is.Not.Null,                                  "an acmeIdentifier extension");
                Assert.That(acmeIdentifier?.Critical,                                       Is.True,                                      "the acmeIdentifier critical");
                Assert.That(acmeIdentifier?.RawData,                                        Is.EqualTo((Byte[]) [ 0x04, 0x20, .. SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization)) ]),
                                                                                                                                          "an OCTET STRING of the SHA-256 of the key authorization");
            }

        }

        #endregion

    }

}
