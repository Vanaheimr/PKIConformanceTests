namespace PKIConformance.Core.Peers
{

    /// <summary>
    /// uacme (https://github.com/ndilieto/uacme), the ACME client in C, as a
    /// peer: Debian's package, its configuration directory the peer's own, its
    /// answers to http-01 written by its own hook script into a directory the
    /// bench's web server serves.
    /// </summary>
    /// <remarks>
    /// uacme takes no CA file: it trusts what libcurl-gnutls trusts, the system's
    /// bundle. The bench lays a bundle with its root over it in the namespace of
    /// the run (<see cref="TestEnvironment.TrustSystemWide"/>).
    /// </remarks>
    public sealed class Uacme(String TrustedRootFile) : Peer("uacme", TrustedRootFile)
    {

        /// <summary>The hook Debian ships, which writes the answers of http-01 as files.</summary>
        public const String Hook = "/usr/share/uacme/uacme.sh";

        /// <summary>The hook of dns-01 Debian ships, which writes the record by nsupdate (RFC 2136) and waits until the name servers answer it.</summary>
        public const String NSUpdateHook = "/usr/share/uacme/nsupdate.sh";

        /// <summary>The hook of tls-alpn-01 Debian ships, for ualpn: it declines every other challenge.</summary>
        public const String ALPNHook = "/usr/share/uacme/ualpn.sh";

        #region Properties

        /// <summary>What <c>uacme --version</c> says.</summary>
        public static String Version
            => version.Value;

        private static readonly Lazy<String> version = new (() => Wsl.Run("uacme --version 2>&1", TimeSpan.FromSeconds(15)).StdOut.Trim().Split('\n').First().Trim());

        /// <summary>"uacme 1.7.6 (Debian)" - its column of the interop matrix.</summary>
        public static String Name
            => $"uacme {Version.Split(' ')[^1]} (Debian)";

        #endregion


        #region Run(DirectoryURL, Arguments, WellKnown = null, Timeout = null)

        /// <summary>
        /// Run uacme against the directory with the given options and command;
        /// the configuration directory is added, and where the answers of
        /// http-01 go (UACME_CHALLENGE_PATH of its hook).
        /// </summary>
        public Wsl.Result Run(String     DirectoryURL,
                              String     Arguments,
                              String?    WellKnown  = null,
                              TimeSpan?  Timeout    = null)

            => Shell($"{(WellKnown is not null ? $"UACME_CHALLENGE_PATH={Quote(WellKnown)} " : "")}uacme -v -a {Quote(DirectoryURL)} -c {Quote(WslDirectory)} {Arguments}",
                     Timeout ?? TimeSpan.FromSeconds(180));

        #endregion

        #region ConfigureNSUpdate(DNS)

        /// <summary>
        /// A copy of Debian's <see cref="NSUpdateHook"/>, configured as its
        /// comments say - the settings at its top - for the BIND of the test: the
        /// server and its port, the TSIG key, and the dig it asks. Nothing else
        /// of the hook is changed.
        /// </summary>
        /// <remarks>
        /// The hook asks whether the record is there yet at each name server of
        /// the zone, by name - "dig @ns.acme.test. ..." - which no resolver of the
        /// bench knows (and /etc/hosts never matches with the final dot). Its dig
        /// is therefore one that asks the BIND of the test for every server: in
        /// the bench, every name server of the zone is that BIND.
        /// </remarks>
        /// <returns>The path of the copy, as the peer sees it - for -h.</returns>
        public String ConfigureNSUpdate(Bind DNS)
        {

            var dig      = Write("dig.sh", $$"""
                                             #!/bin/sh
                                             # dig of the bench: every name server of the zone is the BIND of the test.
                                             for argument do
                                                 shift
                                                 case "$argument" in
                                                     @*) ;;
                                                     *)  set -- "$@" "$argument" ;;
                                                 esac
                                             done
                                             exec dig -p {{DNS.Port}} @127.0.0.1 "$@"
                                             """.ReplaceLineEndings("\n") + "\n");

            Shell($"chmod 0755 {Quote(dig)}", TimeSpan.FromSeconds(15));

            var hook     = Shell($"cat {NSUpdateHook}", TimeSpan.FromSeconds(15));
            var settings = new Dictionary<String, String> {
                               [ "DIG=dig"          ] = $"DIG={Quote(dig)}",
                               [ "NSUPDATE_SERVER=" ] = $"NSUPDATE_SERVER=\"127.0.0.1 {DNS.Port}\"",
                               [ "NSUPDATE_KEY="    ] = $"NSUPDATE_KEY={Quote(DNS.KeyFile)}"
                           };

            var lines    = hook.StdOut.Split('\n');

            foreach (var (setting, value) in settings)
            {

                var index = Array.IndexOf(lines, setting);

                if (!hook.Success || index < 0)
                    throw new InvalidOperationException($"{NSUpdateHook} has no line \"{setting}\" to configure:\n{hook}");

                lines[index] = value;

            }

            var path     = Write("nsupdate.sh", String.Join('\n', lines));
            Shell($"chmod 0755 {Quote(path)}", TimeSpan.FromSeconds(15));

            return path;

        }

        #endregion

        #region StartUALPN(Port)

        /// <summary>
        /// ualpn - uacme's own TLS proxy for tls-alpn-01 - on 127.0.0.1 at the
        /// port, as a user: its control socket and pid file of the peer's own,
        /// its backend for every other handshake a port nobody listens at. And a
        /// copy of Debian's <see cref="ALPNHook"/> that talks to that socket - the
        /// one change: "ualpn -s socket" for "ualpn", as it would be at
        /// /var/run/ualpn.sock as root.
        /// </summary>
        /// <returns>The path of the hook, as the peer sees it - for -h - and ualpn, stopped where it is disposed.</returns>
        public (String Hook, IDisposable UALPN) StartUALPN(UInt16 Port, UInt16 Backend)
        {

            var id       = Guid.NewGuid().ToString("N")[..12];
            var socket   = $"/tmp/ualpn-{id}.sock";
            var pidFile  = $"/tmp/ualpn-{id}.pid";
            var logFile  = $"/tmp/ualpn-{id}.log";

            var process  = Wsl.StartDetached($"exec ualpn -v -b 127.0.0.1@{Port} -c 127.0.0.1@{Backend} -s {Quote(socket)} -p {Quote(pidFile)} > {Quote(logFile)} 2>&1", asRoot: false);
            var deadline = DateTime.UtcNow.AddSeconds(15);

            while (!Shell($"grep -q 'frontend listening' {Quote(logFile)} && test -S {Quote(socket)}", TimeSpan.FromSeconds(15)).Success)
            {

                if (process.HasExited || DateTime.UtcNow > deadline)
                    throw new InvalidOperationException($"ualpn did not come up: {Shell($"cat {Quote(logFile)}", TimeSpan.FromSeconds(15)).StdOut}");

                Thread.Sleep(100);

            }

            var hook     = Shell($"cat {ALPNHook}", TimeSpan.FromSeconds(15));

            if (!hook.Success || hook.StdOut.Split("| ualpn)").Length != 3)
                throw new InvalidOperationException($"{ALPNHook} does not ask ualpn twice, as \"| ualpn)\":\n{hook}");

            var path     = Write("ualpn.sh", hook.StdOut.Replace("| ualpn)", $"| ualpn -s {Quote(socket)})"));
            Shell($"chmod 0755 {Quote(path)}", TimeSpan.FromSeconds(15));

            return (path, new Stop(() => {
                                       Shell($"ualpn -s {Quote(socket)} -p {Quote(pidFile)} -t; rm -f {Quote(socket)} {Quote(pidFile)} {Quote(logFile)}", TimeSpan.FromSeconds(15));
                                       try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                                       process.Dispose();
                                   }));

        }

        private sealed class Stop(Action Action) : IDisposable
        {
            public void Dispose() => Action();
        }

        #endregion

        #region Certificate(Name) / Key(Name)

        /// <summary>The certificate - leaf and issuers - uacme keeps of the name, or null.</summary>
        public String? Certificate(String Name)
            => Read($"{DirectoryOf(Name)}/cert.pem");

        /// <summary>The private key uacme keeps of the name, or null.</summary>
        public String? Key(String Name)
            => Read($"private/{DirectoryOf(Name)}/key.pem");

        /// <summary>
        /// The directory uacme keeps a name in: a wildcard's without its "*.",
        /// as "*.acme.test" in "acme.test/".
        /// </summary>
        private static String DirectoryOf(String Name)
            => Name.StartsWith("*.", StringComparison.Ordinal) ? Name[2..] : Name;

        #endregion

    }

}
