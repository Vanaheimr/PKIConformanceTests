using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

using PKIConformance.Core.RawACME;

namespace PKIConformance.Core.Peers
{

    /// <summary>
    /// The judge of what a client sent a real ACME server, request by request,
    /// by RawACME - what ScriptedACMEServer checks of every request (phase 3),
    /// read off a recording instead, where the server is not the suite's.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    ///   <item>A POST is "application/jose+json", a JWS of the flattened JSON serialization - "protected", "payload", "signature" and no more (RFC 8555, section 6.2).</item>
    ///   <item>Its protected header has "alg", "nonce", "url", and exactly one of "jwk" and "kid" (section 6.2); the signature holds by the "jwk", or by the one of the account the "kid" names.</item>
    ///   <item>Its "url" is the URL it is sent to (section 6.4).</item>
    ///   <item>Its nonce was handed out by the server, and is used once (section 6.5).</item>
    ///   <item>A request retried after "badNonce" carries the nonce of that answer (section 6.5).</item>
    ///   <item>A GET or HEAD is for the directory, a nonce, or a renewal window (sections 6.3 and 7.2, RFC 9773, section 4.3) - everything else is a POST-as-GET.</item>
    ///   <item>A certificate is asked for as "application/pem-certificate-chain" (section 7.4.2).</item>
    /// </list>
    /// </remarks>
    public static class WireForm
    {

        /// <summary>
        /// What is wrong with the recorded exchanges - nothing, where the client
        /// spoke RFC 8555.
        /// </summary>
        public static IReadOnlyList<String> Judge(IReadOnlyList<HTTPExchange> Exchanges)
        {

            var wrong            = new List<String>();
            var handedOut        = new HashSet<String>(StringComparer.Ordinal);
            var used             = new Dictionary<String, Int32>(StringComparer.Ordinal);
            var accounts         = new Dictionary<String, RawJWK>(StringComparer.Ordinal);
            var certificates     = new HashSet<String>(StringComparer.Ordinal);
            var directory        = (String?) null;
            var newNonce         = (String?) null;
            var renewalInfo      = (String?) null;
            var lastPost         = (HTTPExchange?) null;

            foreach (var exchange in Exchanges.OrderBy(exchange => exchange.Number))
            {

                var where = $"#{exchange.Number} {exchange.Method} {exchange.URL}";

                if (exchange.Method == "POST")
                {

                    if (exchange.ContentType != "application/jose+json")
                        wrong.Add($"{where}: Content-Type '{exchange.ContentType}', not application/jose+json (RFC 8555, section 6.2)");

                    JsonObject? body = null;

                    try
                    {
                        body = JsonNode.Parse(exchange.RequestBody) as JsonObject;
                    }
                    catch (JsonException) { }

                    if (body is null)
                    {
                        wrong.Add($"{where}: the body is no JSON object");
                        lastPost = exchange;
                        continue;
                    }

                    var members = body.Select(member => member.Key).Order(StringComparer.Ordinal).ToArray();

                    if (!members.SequenceEqual([ "payload", "protected", "signature" ]))
                        wrong.Add($"{where}: the JWS has {System.String.Join(", ", members)}, not exactly protected, payload and signature (RFC 8555, section 6.2)");

                    RawJWS      jws;
                    JsonObject  header;

                    try
                    {
                        jws    = RawJWS.ParseFlattened(exchange.RequestBody);
                        header = JsonNode.Parse(jws.ProtectedJSON) as JsonObject ?? throw new FormatException("not an object");
                    }
                    catch (Exception e) when (e is FormatException or JsonException)
                    {
                        wrong.Add($"{where}: no JWS of the flattened JSON serialization: {e.Message}");
                        lastPost = exchange;
                        continue;
                    }

                    var alg    = Member(header, "alg");
                    var nonce  = Member(header, "nonce");
                    var url    = Member(header, "url");
                    var kid    = Member(header, "kid");
                    var jwk    = header["jwk"] as JsonObject;

                    if (alg is null)
                        wrong.Add($"{where}: no \"alg\" (RFC 8555, section 6.2)");

                    if (url != exchange.URL.OriginalString)
                        wrong.Add($"{where}: \"url\" is '{url}', not the URL the request went to (RFC 8555, section 6.4)");

                    if (nonce is null)
                        wrong.Add($"{where}: no \"nonce\" (RFC 8555, section 6.5)");

                    else
                    {

                        if (used.TryGetValue(nonce, out var before))
                            wrong.Add($"{where}: the nonce of #{before} used again (RFC 8555, section 6.5)");

                        else if (!handedOut.Contains(nonce))
                            wrong.Add($"{where}: a nonce the server never handed out (RFC 8555, section 6.5)");

                        used.TryAdd(nonce, exchange.Number);

                        if (lastPost is { ProblemType: "urn:ietf:params:acme:error:badNonce", ReplayNonce: String fresh } &&
                            lastPost.URL == exchange.URL &&
                            nonce != fresh)
                            wrong.Add($"{where}: retried after the badNonce of #{lastPost.Number} with a nonce other than the one of that answer (RFC 8555, section 6.5)");

                    }

                    if ((jwk is null) == (kid is null))
                        wrong.Add($"{where}: {(jwk is null ? "neither" : "both")} \"jwk\" {(jwk is null ? "nor" : "and")} \"kid\" (RFC 8555, section 6.2)");

                    RawJWK? key = null;

                    if (jwk is not null)
                    {
                        try
                        {
                            key = RawJWK.Parse(jwk.ToJsonString());
                        }
                        catch (FormatException e)
                        {
                            wrong.Add($"{where}: a \"jwk\" RawACME cannot read: {e.Message}");
                        }
                    }
                    // A "kid" of an account opened before the recording: unsigned here.
                    else if (kid is not null)
                        accounts.TryGetValue(kid, out key);

                    if (key is not null && alg is not null)
                    {

                        Boolean verified;

                        try
                        {
                            verified = jws.VerifiedBy(key, alg);
                        }
                        catch (CryptographicException)
                        {
                            verified = false;
                        }

                        if (!verified)
                            wrong.Add($"{where}: the signature does not hold by {(jwk is not null ? "its \"jwk\"" : "the key of the account")}");

                    }

                    // The account of a "jwk": where the server says it is.
                    if (jwk is not null && key is not null && exchange.Status is 200 or 201 && exchange.Location is String location)
                        accounts[location] = key;

                    if (certificates.Contains(exchange.URL.OriginalString) &&
                        exchange.Accept?.Contains("application/pem-certificate-chain", StringComparison.OrdinalIgnoreCase) != true)
                        wrong.Add($"{where}: a certificate asked for as '{exchange.Accept}', not application/pem-certificate-chain (RFC 8555, section 7.4.2)");

                    lastPost = exchange;

                }

                else
                {

                    var target = exchange.URL.OriginalString;

                    // The directory is what a client GETs first.
                    if (directory is null && exchange.Method == "GET")
                        directory = target;

                    var allowed = exchange.Method == "GET"  && target == directory
                                  || exchange.Method is "GET" or "HEAD" && target == newNonce      // section 7.2
                                  || exchange.Method == "GET"  && renewalInfo is not null && target.StartsWith(renewalInfo + "/", StringComparison.Ordinal);

                    if (!allowed)
                        wrong.Add($"{where}: a {exchange.Method} where RFC 8555, section 6.3 has a POST-as-GET");

                }

                if (exchange.ReplayNonce is String handed)
                    handedOut.Add(handed);

                // What the answers name: the renewal window's resource, the certificates.
                try
                {
                    if (exchange.Header("Content-Type")?.Contains("json", StringComparison.OrdinalIgnoreCase) == true &&
                        JsonNode.Parse(exchange.ResponseBody) is JsonObject answer)
                    {

                        if (Member(answer, "newNonce") is String nonceURL)
                            newNonce = nonceURL;

                        if (Member(answer, "renewalInfo") is String info)
                            renewalInfo = info.TrimEnd('/');

                        if (Member(answer, "certificate") is String certificate)
                            certificates.Add(certificate);

                    }
                }
                catch (JsonException) { }

            }

            return wrong;

        }

        /// <summary>
        /// What is wrong with the server's answers in the recorded exchanges -
        /// nothing, where the server spoke RFC 8555. The other half of
        /// <see cref="Judge"/>: where both ends are this family's (PLAN.md,
        /// section 4.7), neither may hide a misreading behind the other.
        /// </summary>
        /// <remarks>
        /// <list type="bullet">
        ///   <item>Every successful answer to a POST carries a Replay-Nonce, and an error answer should too (RFC 8555, section 6.5); so does an answer of newNonce, with "Cache-Control: no-store" (section 7.2).</item>
        ///   <item>A Replay-Nonce is base64url without padding (section 6.5.1), and none is handed out twice (section 6.5).</item>
        ///   <item>No answer is a 5xx: the server failed, whatever the request was.</item>
        ///   <item>An error answer is a problem document of ACME's namespace (sections 6.7 and 6.7.1 - RFC 7807).</item>
        ///   <item>newAccount answers 201, or 200 for a key of an account, with the account's Location (sections 7.3 and 7.3.1); newOrder answers 201 with the order's Location (section 7.4).</item>
        ///   <item>An order has "status", "identifiers", "authorizations" and "finalize", and "expires" while pending or valid (section 7.1.3); its status is one of section 7.1.6.</item>
        ///   <item>An authorization has "identifier", "status" and "challenges", the identifier of a wildcard without its "*." and with "wildcard": true (section 7.1.4).</item>
        ///   <item>A challenge has "type", "url" and "status"; the token of http-01 and dns-01 is base64url of at least 128 bits (sections 8.3 and 8.4).</item>
        ///   <item>A resource of JSON is "application/json"; a certificate asked for as "application/pem-certificate-chain" is one (section 7.4.2).</item>
        /// </list>
        /// </remarks>
        public static IReadOnlyList<String> JudgeAnswers(IReadOnlyList<HTTPExchange> Exchanges)
        {

            var wrong           = new List<String>();
            var nonces          = new Dictionary<String, Int32>(StringComparer.Ordinal);
            var directory       = (JsonObject?) null;
            var authorizations  = new Dictionary<String, JsonObject>(StringComparer.Ordinal);
            var wildcards       = new List<(Int32 Number, String Base, IReadOnlyList<String> Authorizations)>();

            foreach (var exchange in Exchanges.OrderBy(exchange => exchange.Number))
            {

                var where       = $"#{exchange.Number} {exchange.Method} {exchange.URL} -> {exchange.Status}";
                var target      = exchange.URL.OriginalString;
                var contentType = exchange.Header("Content-Type") ?? "";
                var newNonce    = directory is not null && Member(directory, "newNonce") == target;

                #region Nonces (sections 6.5, 6.5.1, 7.2)

                if (exchange.ReplayNonce is String nonce)
                {

                    if (nonce.Length == 0 || !nonce.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_'))
                        wrong.Add($"{where}: a Replay-Nonce '{nonce}' that is no base64url without padding (RFC 8555, section 6.5.1)");

                    if (nonces.TryGetValue(nonce, out var before))
                        wrong.Add($"{where}: the Replay-Nonce of #{before} handed out again (RFC 8555, section 6.5)");
                    else
                        nonces[nonce] = exchange.Number;

                }

                else if (exchange.Method == "POST")
                    wrong.Add(exchange.Status < 400
                                  ? $"{where}: a successful answer to a POST without a Replay-Nonce (RFC 8555, section 6.5: MUST)"
                                  : $"{where}: an error answer to a POST without a Replay-Nonce (RFC 8555, section 6.5: SHOULD)");

                else if (newNonce)
                    wrong.Add($"{where}: newNonce without a Replay-Nonce (RFC 8555, section 7.2)");

                if (newNonce && exchange.Header("Cache-Control")?.Contains("no-store", StringComparison.OrdinalIgnoreCase) != true)
                    wrong.Add($"{where}: newNonce without \"Cache-Control: no-store\", but '{exchange.Header("Cache-Control")}' (RFC 8555, section 7.2)");

                #endregion

                #region Errors (section 6.7)

                if (exchange.Status >= 500)
                    wrong.Add($"{where}: the server failed: {exchange.ResponseBody}");

                if (exchange.Status >= 400)
                {

                    if (!contentType.StartsWith("application/problem+json", StringComparison.OrdinalIgnoreCase))
                        wrong.Add($"{where}: an error answer as '{contentType}', not as a problem document, application/problem+json (RFC 8555, section 6.7)");

                    else if (exchange.ProblemType is not String type || !type.StartsWith("urn:ietf:params:acme:error:", StringComparison.Ordinal))
                        wrong.Add($"{where}: a problem of the type '{exchange.ProblemType}', none of ACME's namespace (RFC 8555, section 6.7)");

                    continue;

                }

                #endregion

                JsonObject? answer = null;

                if (contentType.Contains("json", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        answer = JsonNode.Parse(exchange.ResponseBody) as JsonObject;
                    }
                    catch (JsonException)
                    {
                        wrong.Add($"{where}: '{contentType}', and no JSON");
                    }
                }

                if (answer is not null && Member(answer, "newNonce") is not null)
                    directory ??= answer;

                #region newAccount and newOrder (sections 7.3, 7.3.1, 7.4)

                if (exchange.Method == "POST" && directory is not null)
                {

                    if (Member(directory, "newAccount") == target)
                    {

                        if (exchange.Status is not (200 or 201))
                            wrong.Add($"{where}: newAccount answered {exchange.Status}, neither 201 nor 200 (RFC 8555, sections 7.3 and 7.3.1)");

                        if (exchange.Location is null)
                            wrong.Add($"{where}: newAccount answered without the account's Location (RFC 8555, sections 7.3 and 7.3.1)");

                    }

                    if (Member(directory, "newOrder") == target)
                    {

                        if (exchange.Status != 201)
                            wrong.Add($"{where}: newOrder answered {exchange.Status}, not 201 (RFC 8555, section 7.4)");

                        if (exchange.Location is null)
                            wrong.Add($"{where}: newOrder answered without the order's Location (RFC 8555, section 7.4)");

                    }

                }

                #endregion

                #region Certificates (section 7.4.2)

                if (exchange.Accept?.Contains("application/pem-certificate-chain", StringComparison.OrdinalIgnoreCase) == true &&
                    !contentType.StartsWith("application/pem-certificate-chain", StringComparison.OrdinalIgnoreCase))
                    wrong.Add($"{where}: a certificate asked for as application/pem-certificate-chain, and answered as '{contentType}' (RFC 8555, section 7.4.2)");

                #endregion

                if (answer is null)
                    continue;

                if (!contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
                    wrong.Add($"{where}: a resource of JSON as '{contentType}', not application/json");

                #region Orders (sections 7.1.3, 7.1.6)

                if (answer.ContainsKey("finalize"))
                {

                    var status = Member(answer, "status");

                    foreach (var member in new[] { "status", "identifiers", "authorizations", "finalize" })
                        if (!answer.ContainsKey(member))
                            wrong.Add($"{where}: an order without \"{member}\" (RFC 8555, section 7.1.3)");

                    if (status is not null and not ("pending" or "ready" or "processing" or "valid" or "invalid"))
                        wrong.Add($"{where}: an order of the status \"{status}\" (RFC 8555, section 7.1.6)");

                    if (status is "pending" or "valid" && Member(answer, "expires") is null)
                        wrong.Add($"{where}: an order \"{status}\" without \"expires\" (RFC 8555, section 7.1.3: REQUIRED)");

                    var urls = (answer["authorizations"] as JsonArray)?.Select(url => url is JsonValue value && value.TryGetValue<String>(out var text) ? text : null).OfType<String>().ToArray() ?? [];

                    foreach (var identifier in (answer["identifiers"] as JsonArray)?.OfType<JsonObject>() ?? [])
                        if (Member(identifier, "type") == "dns" && Member(identifier, "value") is String value && value.StartsWith("*.", StringComparison.Ordinal))
                            wildcards.Add((exchange.Number, value[2..], urls));

                }

                #endregion

                #region Authorizations and their challenges (sections 7.1.4, 8.3, 8.4)

                if (answer["challenges"] is JsonArray challenges)
                {

                    authorizations[target] = answer;

                    foreach (var member in new[] { "identifier", "status" })
                        if (!answer.ContainsKey(member))
                            wrong.Add($"{where}: an authorization without \"{member}\" (RFC 8555, section 7.1.4)");

                    if (answer["identifier"] is JsonObject identifier && Member(identifier, "value") is String value && value.StartsWith("*.", StringComparison.Ordinal))
                        wrong.Add($"{where}: an authorization of '{value}', the \"*.\" kept (RFC 8555, section 7.1.4: the domain name with the wildcard removed)");

                    foreach (var challenge in challenges.OfType<JsonObject>())
                        JudgeChallenge(challenge, where, wrong);

                }

                else if (answer.ContainsKey("token") && answer.ContainsKey("type"))
                    JudgeChallenge(answer, where, wrong);

                #endregion

            }

            // Section 7.1.4: "wildcard ... MUST be present and true for
            // authorizations created as a result of a newOrder request containing
            // a DNS identifier with a value that was a wildcard domain name".
            foreach (var (number, @base, urls) in wildcards)
            {

                var seen = urls.Where(authorizations.ContainsKey).Select(url => authorizations[url]).ToArray();

                if (seen.Length == urls.Count &&
                    !seen.Any(authorization => authorization["identifier"] is JsonObject identifier &&
                                               Member(identifier, "value") == @base &&
                                               authorization["wildcard"] is JsonValue wildcard && wildcard.TryGetValue<Boolean>(out var isWildcard) && isWildcard))
                    wrong.Add($"#{number}: the order of '*.{@base}' has no authorization of '{@base}' with \"wildcard\": true (RFC 8555, section 7.1.4: MUST)");

            }

            return wrong;

        }

        private static void JudgeChallenge(JsonObject Challenge, String Where, List<String> Wrong)
        {

            foreach (var member in new[] { "type", "url", "status" })
                if (!Challenge.ContainsKey(member))
                    Wrong.Add($"{Where}: a challenge without \"{member}\" (RFC 8555, section 7.1.5)");

            if (Member(Challenge, "type") is "http-01" or "dns-01")
            {

                var token = Member(Challenge, "token");

                if (token is null)
                    Wrong.Add($"{Where}: a challenge {Member(Challenge, "type")} without a token (RFC 8555, sections 8.3 and 8.4)");

                else if (!RawBase64Url.TryDecode(token, out var octets, out _) || token.Contains('='))
                    Wrong.Add($"{Where}: the token '{token}' is no base64url without padding (RFC 8555, section 8.3)");

                else if (octets.Length < 16)
                    Wrong.Add($"{Where}: the token '{token}' has {octets.Length * 8} bits, fewer than 128 (RFC 8555, section 8.3)");

            }

        }

        private static String? Member(JsonObject Object, String Name)

            => Object[Name] is JsonValue value && value.TryGetValue<String>(out var text)
                   ? text
                   : null;

    }

}
