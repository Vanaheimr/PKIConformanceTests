using System.Diagnostics;

using NUnit.Framework;

namespace PKIConformance.Core
{

    /// <summary>
    /// One-time capability probing (WSL, the peers, the way from WSL to a server
    /// of this process, Docker) with Assert.Ignore-based gating, so that an
    /// environment without a prerequisite skips instead of failing - and says
    /// what would provide it.
    /// </summary>
    public static class TestEnvironment
    {

        /// <summary>
        /// What build/peers/setup-wsl.sh installs, for the hints below.
        /// </summary>
        public const String SetupHint = "wsl -u root sh build/peers/setup-wsl.sh";

        #region WSL

        /// <summary>
        /// Require a POSIX shell with the given peers on its PATH.
        /// </summary>
        /// <param name="tools">The executables the calling test needs on the PATH.</param>
        /// <remarks>
        /// The category is still called <c>WSL</c> because that is where the peers
        /// live on a developer machine. On a Linux host - a CI runner, say - the
        /// same tests run against the peers directly, with no bridge and no
        /// firewall between them and the server under test.
        /// </remarks>
        public static void RequireWsl(params String[] tools)
        {

            if (!Wsl.IsAvailable)
                Assert.Ignore(Wsl.UsesWslBridge
                                  ? $"WSL is not available - skipping. Install WSL, then: {SetupHint}"
                                  :  "No POSIX shell available - skipping.");

            foreach (var tool in tools)
                if (!Wsl.HasTool(tool))
                    Assert.Ignore(Wsl.UsesWslBridge
                                      ? $"'{tool}' not found inside WSL - skipping. Install the peers: {SetupHint}"
                                      : $"'{tool}' not found on the PATH - skipping. Install the peers: sh build/peers/setup-wsl.sh");

        }

        /// <summary>
        /// Require that a peer inside WSL reaches the given URL of a server of this
        /// process. Under WSL's NAT that is the Windows host's address, and the
        /// Windows firewall decides; natively it is the one loopback.
        /// </summary>
        /// <param name="URL">What a peer is to reach.</param>
        /// <param name="TrustedRootFile">The PEM file of the root its TLS is trusted by, as this process names it.</param>
        public static void RequireReachableFromWsl(Uri     URL,
                                                   String  TrustedRootFile)
        {

            RequireWsl("curl");

            var result = Wsl.Run($"curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 --cacert '{Wsl.ToWslPath(TrustedRootFile)}' '{URL}'", TimeSpan.FromSeconds(15));

            // 60: the connection was there, and the TLS was not the bench's - a
            // broken bench, not a closed way, and not to be skipped over.
            if (result.ExitCode == 60)
                Assert.Fail($"{URL} answers WSL with a TLS certificate the bench's root ({TrustedRootFile}) does not vouch for. {result}");

            if (!result.Success || result.StdOut.Trim() is "" or "000")
                Assert.Ignore($"{URL} cannot be reached from WSL - skipping. Under WSL's NAT the Windows firewall has to let " +
                              $"WSL in (or set networkingMode=mirrored in .wslconfig), or run the suite inside WSL: build/test-in-wsl.sh. {result}");

        }

        #endregion

        #region Windows

        /// <summary>
        /// What build/peers/setup-windows.ps1 installs, for the hints below.
        /// </summary>
        public const String WindowsSetupHint = @"powershell -ExecutionPolicy Bypass -File build\peers\setup-windows.ps1";

        /// <summary>
        /// Require Windows, with the given files of the Windows leg's peers
        /// installed (Pins.WindowsLib) and the host's own openssl to judge by.
        /// </summary>
        public static void RequireWindows(params String[] Files)
        {

            if (!OperatingSystem.IsWindows())
                Assert.Ignore("The peers of the Windows leg run on Windows - skipping.");

            foreach (var file in Files)
                if (!File.Exists(file))
                    Assert.Ignore($"'{file}' not found - skipping. Install the peers of the Windows leg: {WindowsSetupHint}");

            if (OpenSSL.NativeExecutable is null)
                Assert.Ignore("No openssl.exe on the PATH, which judges what the Windows leg was issued - skipping. Git for Windows has one.");

        }

        #endregion

        #region Bench names / system trust

        /// <summary>
        /// Skip where the names of the bench (<see cref="BenchNames"/>) do not
        /// resolve to the loopback - a run outside build/bench-namespace.sh.
        /// </summary>
        public static void RequireBenchNames()
        {
            if (!BenchNames.Resolve)
                Assert.Ignore("The names of the bench (www.acme.test, ...) do not resolve to the loopback - skipping. " +
                              "A real client may resolve the names of its order itself: run inside build/bench-namespace.sh, as build/test-in-wsl.sh does.");
        }

        /// <summary>
        /// Have the system's CA bundle trust the given root as well - for a peer
        /// that takes no CA file of its own (uacme). Done by laying a bundle with
        /// the root over /etc/ssl/certs/ca-certificates.crt, in the namespace of
        /// build/bench-namespace.sh alone: the system's bundle is never touched.
        /// In a CI container, which has no namespace of its own and is thrown
        /// away, the bundle is written in place instead. Skips where neither can
        /// be done.
        /// </summary>
        public static void TrustSystemWide(String RootFile)
        {

            const String bundle = "/etc/ssl/certs/ca-certificates.crt";

            if (Wsl.UsesWslBridge || Environment.GetEnvironmentVariable("PKICONFORMANCE_BENCH_HOSTS") is null)
                Assert.Ignore("The system's CA bundle is laid over in the run of build/bench-namespace.sh only - skipping.");

            // "0 1000 1" in a namespace of build/bench-namespace.sh; "0 0 4294967295" outside of any.
            var map         = File.Exists("/proc/self/uid_map") ? File.ReadAllText("/proc/self/uid_map").Split((Char[]) [ ' ', '\t', '\n' ], StringSplitOptions.RemoveEmptyEntries) : [];
            var inNamespace = map is [ "0", var outside, .. ] && outside != "0";

            if (!inNamespace && Environment.GetEnvironmentVariable("CI") is null)
                Assert.Ignore("Not in a user namespace of its own, and no CI container: the system's CA bundle is not laid over - skipping.");

            var path = Path.Combine(Path.GetTempPath(), $"pkiconformance-bundle-{Guid.NewGuid():N}.crt");
            File.WriteAllText(path, File.ReadAllText(bundle) + "\n" + File.ReadAllText(RootFile) + "\n");

            // In the namespace, laid over; in a CI container - root, without the
            // CAP_SYS_ADMIN a mount needs, and thrown away after the run - written
            // in place, as build/bench-namespace.sh writes /etc/hosts there.
            var mounted = Wsl.Run(inNamespace
                                      ? $"mount --bind '{path}' '{bundle}'"
                                      : $"cat '{path}' > '{bundle}'",
                                  TimeSpan.FromSeconds(15));

            if (!mounted.Success)
                Assert.Ignore($"The system's CA bundle could not be laid over - skipping: {mounted}");

        }

        #endregion

        #region Online

        /// <summary>
        /// The switch a run of the tests of the category Online needs:
        /// PKICONFORMANCE_ONLINE=1.
        /// </summary>
        public const String OnlineSwitch = "PKICONFORMANCE_ONLINE";

        /// <summary>
        /// Require that the run was asked to go to the internet - a CA of the
        /// world, where a run opens accounts. A filter that leaves the category
        /// Online out is not enough to keep a run at home: a run with no filter
        /// at all would go. So the tests of Online skip unless the switch is
        /// set, whatever the filter.
        /// </summary>
        public static void RequireOnline()
        {
            if (Environment.GetEnvironmentVariable(OnlineSwitch) != "1")
                Assert.Ignore($"A test of a CA on the internet, which opens accounts there - skipping. Opt in with {OnlineSwitch}=1.");
        }

        #endregion

        #region Docker

        /// <summary>
        /// How long <c>docker info</c> may take. A daemon that is only waking
        /// up - a CI runner just after boot - can take more than 5 s to answer
        /// (the boulder lane of the nightly of 2026-12-03 skipped every test
        /// over it); one that is not there at all fails at once, so waiting
        /// longer costs nothing where Docker is absent.
        /// </summary>
        private static readonly TimeSpan DockerProbeTimeout = TimeSpan.FromSeconds(30);

        private static readonly Lazy<Boolean> hasDocker = new(() => {
            try
            {

                // On Windows the daemon lives in WSL, as everything else of the peers does.
                if (Wsl.UsesWslBridge)
                    return Wsl.IsAvailable && Wsl.Run("docker info --format '{{.ServerVersion}}'", DockerProbeTimeout, asRoot: true).Success;

                using var process = Process.Start(new ProcessStartInfo {
                                                      FileName                = "docker",
                                                      Arguments               = "info --format {{.ServerVersion}}",
                                                      RedirectStandardOutput  = true,
                                                      RedirectStandardError   = true,
                                                      UseShellExecute         = false,
                                                      CreateNoWindow          = true
                                                  });

                if (process is null)
                    return false;

                if (!process.WaitForExit(DockerProbeTimeout))
                {
                    try { process.Kill(entireProcessTree: true); } catch { }
                    return false;
                }

                return process.ExitCode == 0;

            }
            catch
            {
                return false;
            }
        });

        public static Boolean HasDockerDaemon
            => hasDocker.Value;

        public static void RequireDocker()
        {
            if (!HasDockerDaemon)
                Assert.Ignore("No reachable Docker daemon - skipping Docker-based interop test.");
        }

        #endregion

    }

}
