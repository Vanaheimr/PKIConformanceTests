using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace PKIConformance.Core.Scripted
{

    /// <summary>
    /// A request the host was sent: what a validator asked, and how.
    /// </summary>
    /// <param name="TLS">Whether it came over TLS (<see cref="ScriptedChallengeHost.ServeTLS"/>).</param>
    public sealed record HostRequest(String                                Method,
                                     String                                Target,
                                     String?                               Host,
                                     IReadOnlyDictionary<String, String>   Headers,
                                     IPEndPoint                            Local,
                                     IPEndPoint                            Remote,
                                     DateTimeOffset                        At,
                                     Boolean                               TLS = false)
    {

        /// <summary>The path of the request target, without a query.</summary>
        public String Path
            => Target.Split('?')[0];

    }

    /// <summary>
    /// A handshake of tls-alpn-01 the host answered: the server name the client
    /// indicated, and the application protocol negotiated.
    /// </summary>
    public sealed record ALPNHandshake(String?         ServerName,
                                       String          Protocol,
                                       DateTimeOffset  At);

    /// <summary>
    /// What the host answers a request: a status, header fields and a body - or
    /// raw octets, or nothing at all for as long as it takes.
    /// </summary>
    /// <param name="Status">The status code.</param>
    /// <param name="Body">The body.</param>
    /// <param name="Headers">More header fields, verbatim.</param>
    /// <param name="Delay">How long to wait before answering.</param>
    /// <param name="Raw">The octets of the whole answer, sent as they are instead of all the above.</param>
    /// <param name="Hang">Never answer, and keep the connection open until the host stops.</param>
    public sealed record HostAnswer(Int32                                     Status   = 200,
                                    Byte[]?                                   Body     = null,
                                    IReadOnlyList<(String Name, String Value)>? Headers  = null,
                                    TimeSpan                                  Delay    = default,
                                    Byte[]?                                   Raw      = null,
                                    Boolean                                   Hang     = false)
    {

        /// <summary>The text as the body, ASCII, as application/octet-stream as RFC 8555, section 8.3, shows it.</summary>
        public static HostAnswer Text(String Body, Int32 Status = 200)
            => new (Status, Encoding.ASCII.GetBytes(Body), [ ("Content-Type", "application/octet-stream") ]);

        /// <summary>A redirect to the location.</summary>
        public static HostAnswer Redirect(String Location, Int32 Status = 302)
            => new (Status, [], [ ("Location", Location) ]);

        /// <summary>404, nothing here.</summary>
        public static HostAnswer NotFound
            => new (404, Encoding.ASCII.GetBytes("not found"), [ ("Content-Type", "text/plain") ]);

    }

    /// <summary>
    /// The web server of the names a test proves by http-01 (RFC 8555, section
    /// 8.3): a small HTTP/1.1 server of its own on the loopback addresses - 127.0.0.1
    /// and ::1 on the same port - that answers what the test scripted, and keeps
    /// every request it was sent.
    /// </summary>
    /// <remarks>
    /// <para>
    /// It is written here on a <see cref="TcpListener"/>, not on Hermod's HTTP
    /// server and not on Kestrel: what it is to answer is exactly what a test
    /// says - a body of 9000 bytes, a redirect in a loop, a status line that is
    /// none, an answer that never comes - and what it was asked is exactly what
    /// came over the wire.
    /// </para>
    /// <para>
    /// The server under test is started with its http-01 port set to
    /// <see cref="Port"/>, which is why the host is made before the server.
    /// </para>
    /// <para>
    /// A redirect may lead to HTTPS: <see cref="ServeTLS"/> answers the same
    /// routes over TLS, on a port of its own, with the certificate a test gives
    /// - one nobody trusts, as a name that is yet to get a certificate has.
    /// </para>
    /// </remarks>
    public sealed class ScriptedChallengeHost : IAsyncDisposable
    {

        #region Data

        private const    Int32                                                 MaxHead   = 16 * 1024;

        private readonly List<TcpListener>                                     listeners = [];
        private readonly CancellationTokenSource                               stop      = new();
        private readonly List<Task>                                            loops     = [];
        private readonly ConcurrentDictionary<String, Func<HostRequest, HostAnswer>> routes = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<String, X509Certificate2>       alpnCertificates = new(StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Properties

        /// <summary>The port, the same on 127.0.0.1 and on ::1.</summary>
        public UInt16                         Port       { get; }

        /// <summary>Whether ::1 is listened on as well.</summary>
        public Boolean                        IPv6       { get; }

        /// <summary>Every request, in the order they came.</summary>
        public ConcurrentQueue<HostRequest>   Requests   { get; } = new();

        /// <summary>The TLS handshakes of <see cref="ServeTLS"/> and <see cref="ServeTLSALPN"/> that failed, and why.</summary>
        public ConcurrentQueue<String>        FailedHandshakes  { get; } = new();

        /// <summary>The handshakes of tls-alpn-01 that went through: the server name indicated, and the protocol negotiated.</summary>
        public ConcurrentQueue<ALPNHandshake> ALPNHandshakes    { get; } = new();

        /// <summary>What is answered where no route is scripted: 404.</summary>
        public Func<HostRequest, HostAnswer>  Fallback   { get; set; } = _ => HostAnswer.NotFound;

        #endregion

        #region Constructor(s)

        private ScriptedChallengeHost(UInt16              Port,
                                      IEnumerable<TcpListener> Listeners)
        {

            this.Port  = Port;
            this.listeners.AddRange(Listeners);
            this.IPv6  = listeners.Count > 1;

            foreach (var listener in listeners)
                loops.Add(Task.Run(() => AcceptLoop(listener, null)));

        }

        /// <summary>
        /// A host on a port that is free on both loopback addresses.
        /// </summary>
        public static ScriptedChallengeHost Start()
        {

            for (var attempt = 0; attempt < 20; attempt++)
            {

                var v4 = new TcpListener(IPAddress.Loopback, 0);
                v4.Start();

                var port = (UInt16) ((IPEndPoint) v4.LocalEndpoint).Port;

                if (!Socket.OSSupportsIPv6)
                    return new ScriptedChallengeHost(port, [ v4 ]);

                try
                {
                    var v6 = new TcpListener(IPAddress.IPv6Loopback, port);
                    v6.Start();
                    return new ScriptedChallengeHost(port, [ v4, v6 ]);
                }
                catch (SocketException)
                {
                    v4.Stop();
                }

            }

            throw new InvalidOperationException("No port is free on both 127.0.0.1 and ::1.");

        }

        #endregion


        #region Provision(Token, KeyAuthorization) / Answer(Path, Answer) / AnswerChallenge(Token, Answer) / Forget(Path)

        /// <summary>
        /// The path of a token's key authorization (RFC 8555, section 8.3).
        /// </summary>
        public static String ChallengePath(String Token)
            => $"/.well-known/acme-challenge/{Token}";

        /// <summary>
        /// Serve the key authorization at the path of the token - as a client of
        /// ACME should.
        /// </summary>
        public void Provision(String  Token,
                              String  KeyAuthorization)

            => routes[ChallengePath(Token)] = _ => HostAnswer.Text(KeyAuthorization);

        /// <summary>
        /// Answer requests of the path as the test says.
        /// </summary>
        public void Answer(String                         Path,
                           Func<HostRequest, HostAnswer>  Answer)

            => routes[Path] = Answer;

        /// <summary>
        /// Answer requests of the path of a token as the test says.
        /// </summary>
        public void AnswerChallenge(String                         Token,
                                    Func<HostRequest, HostAnswer>  Answer)

            => routes[ChallengePath(Token)] = Answer;

        /// <summary>
        /// Serve /.well-known/acme-challenge/ from a directory - the webroot a
        /// client writes its answers into as files: certbot's and lego's
        /// "webroot", the WELLKNOWN of dehydrated, the CHALLENGE_PATH of uacme.
        /// </summary>
        /// <param name="Directory">The directory of the answers: a file of the name of each token.</param>
        public void ServeDirectory(String Directory)

            => Fallback = request => {
                              var token = request.Path.StartsWith("/.well-known/acme-challenge/", StringComparison.Ordinal)
                                              ? request.Path["/.well-known/acme-challenge/".Length..]
                                              : null;
                              var file  = token is not null && token.Length > 0 && !token.Contains('/') && !token.Contains("..")
                                              ? System.IO.Path.Combine(Directory, token)
                                              : null;
                              return file is not null && File.Exists(file)
                                         ? HostAnswer.Text(File.ReadAllText(file))
                                         : HostAnswer.NotFound;
                          };

        /// <summary>
        /// The requests of a path.
        /// </summary>
        public IReadOnlyList<HostRequest> RequestsOf(String Path)
            => [.. Requests.Where(request => request.Path == Path)];

        #endregion


        #region ServeTLS(Certificate)

        /// <summary>
        /// Answer the same routes over TLS as well - HTTPS, on 127.0.0.1 and a
        /// port of its own - with the certificate, which must have its private
        /// key.
        /// </summary>
        /// <returns>The port of HTTPS.</returns>
        public UInt16 ServeTLS(X509Certificate2 Certificate)
            => ServeAnotherPort(new TLSMode(_ => Certificate, false));

        /// <summary>
        /// Answer the same routes over TLS as well, with the certificate the
        /// function gives at each handshake - one a test sets, on a port the
        /// server under test was told of before.
        /// </summary>
        /// <returns>The port of HTTPS.</returns>
        public UInt16 ServeTLS(Func<X509Certificate2?> Certificate)
            => ServeAnotherPort(new TLSMode(_ => Certificate(), false));

        /// <summary>
        /// A responder of tls-alpn-01 (RFC 8737): TLS on 127.0.0.1 and a port of
        /// its own that negotiates "acme-tls/1" alone, and answers with the
        /// certificate provisioned for the name the client indicates
        /// (<see cref="ProvisionALPN"/>) - and then closes, as section 3 has it.
        /// </summary>
        /// <returns>The port of tls-alpn-01.</returns>
        public UInt16 ServeTLSALPN()
            => ServeAnotherPort(new TLSMode(serverName => serverName is not null && alpnCertificates.TryGetValue(serverName, out var certificate) ? certificate : null, true));

        /// <summary>
        /// The certificate of tls-alpn-01 for the server name a client indicates.
        /// </summary>
        public void ProvisionALPN(String            ServerName,
                                  X509Certificate2  Certificate)

            => alpnCertificates[ServerName] = Certificate;

        /// <summary>
        /// Answer the same routes over plain HTTP on another port as well - on
        /// 127.0.0.1 and a port of its own.
        /// </summary>
        /// <returns>The other port.</returns>
        public UInt16 ServeHTTP()
            => ServeAnotherPort(null);

        private UInt16 ServeAnotherPort(TLSMode? Mode)
        {

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            lock (listeners)
            {
                listeners.Add(listener);
                loops.Add(Task.Run(() => AcceptLoop(listener, Mode)));
            }

            return (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;

        }

        #endregion


        #region (private) AcceptLoop(Listener, Certificate) / ServeAsync(Client, Certificate)

        /// <summary>
        /// How a listener speaks TLS: the certificate for the server name a
        /// client indicates, and whether it is a responder of tls-alpn-01.
        /// </summary>
        private sealed record TLSMode(Func<String?, X509Certificate2?>  Certificate,
                                      Boolean                           ALPN);

        private static readonly SslApplicationProtocol ACMETLS1 = new ("acme-tls/1");

        private async Task AcceptLoop(TcpListener Listener, TLSMode? Mode)
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var client = await Listener.AcceptTcpClientAsync(stop.Token);
                    _ = Task.Run(() => ServeAsync(client, Mode));
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException)    { }
            catch (SocketException)            { }
        }

        private async Task ServeAsync(TcpClient Client, TLSMode? Mode)
        {

            using (Client)
            {
                try
                {

                    Stream stream = Client.GetStream();

                    if (Mode is not null)
                    {

                        var tls     = new SslStream(stream, leaveInnerStreamOpen: false);
                        stream      = tls;
                        String? sni = null;

                        var options = new SslServerAuthenticationOptions {
                                          ServerCertificateSelectionCallback = (_, serverName) => { sni = serverName; return Mode.Certificate(serverName)!; }
                                      };

                        if (Mode.ALPN)
                            options.ApplicationProtocols = [ ACMETLS1 ];

                        try
                        {
                            await tls.AuthenticateAsServerAsync(options, stop.Token);
                        }
                        catch (Exception e) when (e is AuthenticationException or IOException or ArgumentException or NotSupportedException)
                        {
                            FailedHandshakes.Enqueue($"{(Mode.ALPN ? "tls-alpn-01" : "HTTPS")}, server name '{sni}': {e.Message}");
                            return;
                        }

                        if (Mode.ALPN)
                        {
                            ALPNHandshakes.Enqueue(new ALPNHandshake(sni, tls.NegotiatedApplicationProtocol.ToString(), DateTimeOffset.UtcNow));
                            await tls.DisposeAsync();
                            return;
                        }

                    }

                    await using var _ = stream;

                    var head    = await ReadHeadAsync(stream);

                    if (head is null)
                        return;

                    var lines   = head.Split("\r\n");
                    var request = lines[0].Split(' ');

                    if (request.Length < 3)
                        return;

                    var headers = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);

                    foreach (var line in lines.Skip(1).Where(line => line.Length > 0))
                    {
                        var colon = line.IndexOf(':');
                        if (colon > 0)
                            headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                    }

                    var asked   = new HostRequest(request[0],
                                                  request[1],
                                                  headers.TryGetValue("Host", out var host) ? host : null,
                                                  headers,
                                                  (IPEndPoint) Client.Client.LocalEndPoint!,
                                                  (IPEndPoint) Client.Client.RemoteEndPoint!,
                                                  DateTimeOffset.UtcNow,
                                                  Mode is not null);

                    Requests.Enqueue(asked);

                    var answer  = (routes.TryGetValue(asked.Path, out var route) ? route : Fallback)(asked);

                    if (answer.Hang)
                    {
                        await Task.Delay(Timeout.Infinite, stop.Token);
                        return;
                    }

                    if (answer.Delay > TimeSpan.Zero)
                        await Task.Delay(answer.Delay, stop.Token);

                    if (answer.Raw is not null)
                    {
                        await stream.WriteAsync(answer.Raw, stop.Token);
                        return;
                    }

                    var body    = answer.Body ?? [];
                    var text    = new StringBuilder();

                    text.Append($"HTTP/1.1 {answer.Status} {ReasonOf(answer.Status)}\r\n");
                    text.Append($"Content-Length: {body.Length}\r\n");
                    text.Append("Connection: close\r\n");

                    foreach (var (name, value) in answer.Headers ?? [])
                        text.Append($"{name}: {value}\r\n");

                    text.Append("\r\n");

                    await stream.WriteAsync(Encoding.ASCII.GetBytes(text.ToString()), stop.Token);

                    if (asked.Method != "HEAD")
                        await stream.WriteAsync(body, stop.Token);

                }
                catch (OperationCanceledException) { }
                catch (IOException)                { }
                catch (SocketException)            { }
            }

        }

        private async Task<String?> ReadHeadAsync(Stream Stream)
        {

            var buffer = new Byte[MaxHead];
            var length = 0;

            while (length < buffer.Length)
            {

                var read = await Stream.ReadAsync(buffer.AsMemory(length), stop.Token);

                if (read == 0)
                    return null;

                length += read;

                var text = Encoding.ASCII.GetString(buffer, 0, length);
                var end  = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);

                if (end >= 0)
                    return text[..end];

            }

            return null;

        }

        private static String ReasonOf(Int32 Status)

            => Status switch {
                   200 => "OK",
                   204 => "No Content",
                   301 => "Moved Permanently",
                   302 => "Found",
                   303 => "See Other",
                   307 => "Temporary Redirect",
                   308 => "Permanent Redirect",
                   403 => "Forbidden",
                   404 => "Not Found",
                   500 => "Internal Server Error",
                   _   => "Status"
               };

        #endregion


        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            await stop.CancelAsync();

            lock (listeners)
                foreach (var listener in listeners)
                    listener.Stop();

            try
            {
                Task[] all;
                lock (listeners)
                    all = [.. loops];

                await Task.WhenAll(all).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch { /* a loop stuck in accept goes with the process */ }

            stop.Dispose();

        }

        #endregion

    }

}
