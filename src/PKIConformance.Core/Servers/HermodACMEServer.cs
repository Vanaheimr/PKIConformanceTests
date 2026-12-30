using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

using HermodIPAddress = org.GraphDefined.Vanaheimr.Hermod.IPAddress;

namespace PKIConformance.Core.Servers
{

    /// <summary>
    /// Hermod's ACME server (<c>org.GraphDefined.Vanaheimr.Hermod.ACME.Server</c>):
    /// an <see cref="ACMEServer"/> on one of Hermod's HTTPS servers, started in
    /// this process, that signs with the bench's CA (<see cref="BenchACMEIssuer"/>)
    /// - no PKI anywhere - over HTTPS with a certificate of the bench.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What it keeps - accounts, keys of external account bindings, what was
    /// signed for whom - is in a file of a directory of its own below the
    /// temporary directory, as the PKI keeps it in its store. The issuer keeps
    /// what it signed in memory, and outlives a restart of the server.
    /// </para>
    /// <para>
    /// What is the PKI's and not the server's is not here: a CRL, and the
    /// addresses of a CRL and of an OCSP responder in what is signed. A fixture
    /// that asks for them is ignored, and says so.
    /// </para>
    /// </remarks>
    public sealed class HermodACMEServer : IACMEServerUnderTest
    {

        #region Data

        private readonly String                       directory;
        private readonly String                       stateFile;
        private readonly ACMEServerOptions            options;
        private readonly BenchACMEIssuer              issuer;
        private readonly ACMEValidator                validator;
        private readonly X509Certificate2             tlsCertificate;
        private readonly HermodIPAddress              listenOn;
        private readonly IPPort                       port;
        private readonly Scripted.ScriptedDNSServer?  ownDNS;
        private          ACMEState                    state;
        private          ACMEServer                   server;
        private          HTTPServer                   httpServer;

        #endregion

        #region Properties

        /// <inheritdoc/>
        public String    Name                 { get; }

        /// <inheritdoc/>
        public Uri       DirectoryURL         { get; }

        /// <inheritdoc/>
        public Uri?      DirectoryURLFromWsl  { get; }

        /// <inheritdoc/>
        public BenchTLS  TLS                  { get; }

        /// <inheritdoc/>
        public String    IssuingRootPEM
            => issuer.RootPEM;

        /// <summary>
        /// The server itself, for what a test arranges beyond ACME - never for
        /// what it judges.
        /// </summary>
        public ACMEServer Server
            => server;

        #endregion

        #region Constructor(s)

        private HermodACMEServer(String                       Directory,
                                 String                       StateFile,
                                 ACMEServerOptions            Options,
                                 BenchACMEIssuer              Issuer,
                                 ACMEValidator                Validator,
                                 X509Certificate2             TLSCertificate,
                                 HermodIPAddress              ListenOn,
                                 ACMEState                    State,
                                 ACMEServer                   Server,
                                 HTTPServer                   HTTPServer,
                                 BenchTLS                     TLS,
                                 String?                      WslHost,
                                 Scripted.ScriptedDNSServer?  OwnDNS)
        {

            this.directory       = Directory;
            this.stateFile       = StateFile;
            this.options         = Options;
            this.issuer          = Issuer;
            this.validator       = Validator;
            this.tlsCertificate  = TLSCertificate;
            this.listenOn        = ListenOn;
            this.state           = State;
            this.server          = Server;
            this.httpServer      = HTTPServer;
            this.port            = HTTPServer.TCPPort;
            this.TLS             = TLS;
            this.ownDNS          = OwnDNS;

            var port             = this.port.ToUInt16();

            this.DirectoryURL    = new Uri($"https://127.0.0.1:{port}{ACMEServer.DefaultPath}/directory");
            this.Name            = Revisions.Hermod;

            if (WslHost is not null)
                this.DirectoryURLFromWsl = new Uri($"https://{WslHost}:{port}{ACMEServer.DefaultPath}/directory");

        }

        #endregion


        #region StartAsync(Options = null)

        /// <summary>
        /// Start Hermod's ACME server, signing with a CA of the bench as the
        /// options say.
        /// </summary>
        public static async Task<HermodACMEServer> StartAsync(ACMEServerOptions? Options = null)
        {

            Options ??= new ACMEServerOptions();

            if (Options.RevocationAddresses)
                Assert.Ignore("Hermod's ACME server names no CRL and no OCSP responder in what it signs: those are its issuer's, " +
                              "and the bench's CA of these tests is no PKI. What a relying party sees of a revocation is the PKI's alone (PLAN.md, section 7.1).");

            var directory  = Path.Combine(Path.GetTempPath(), "pkiconformance-hermod-" + Guid.NewGuid().ToString("N")[..12]);
            var stateFile  = Path.Combine(directory, "acme", "accounts.json");
            Directory.CreateDirectory(Path.GetDirectoryName(stateFile)!);

            // Where a peer inside WSL reaches this process: the Windows host behind
            // WSL's NAT, or the one loopback natively. Named in the TLS certificate.
            var wslHost    = Options.ReachableFromWsl ? Wsl.WindowsHostAddress : null;
            var tls        = BenchTLS.Create(directory, [ "127.0.0.1", "::1", "localhost", .. wslHost is null ? Array.Empty<String>() : [ wslHost ] ]);

            // Exported and read again: SslStream on Windows wants a key it can use.
            using var pem  = X509Certificate2.CreateFromPemFile(tls.FullChainFile, tls.PrivateKeyFile);
            var tlsCert    = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), null);

            // Every name the server resolves it resolves through its DNSClient:
            // where a test names none, one of a name server of the bench's own,
            // which knows the names of the bench (PLAN.md, section 0.3).
            var ownDNS     = Options.DNSClient is null ? new Scripted.ScriptedDNSServer().AddBenchNames() : null;
            var dnsClient  = Options.DNSClient ?? ownDNS!.NewDNSClient();

            var issuer     = new BenchACMEIssuer(Options.Clock, Options.AlternateChain);
            var validator  = new ACMEValidator(dnsClient);
            var listenOn   = Options.ReachableFromWsl ? IPv4Address.Any : IPv4Address.Localhost;

            try
            {

                var state  = new ACMEState(stateFile, Options.Clock);
                var acme   = NewServer(issuer, state, validator, Options);
                var http   = await Listen(listenOn, IPPort.Zero, tlsCert);

                acme.AttachTo(http);

                return new HermodACMEServer(directory,
                                            stateFile,
                                            Options,
                                            issuer,
                                            validator,
                                            tlsCert,
                                            listenOn,
                                            state,
                                            acme,
                                            http,
                                            tls,
                                            wslHost,
                                            ownDNS);

            }
            catch
            {
                validator.Dispose();
                issuer.   Dispose();
                tlsCert.  Dispose();
                if (ownDNS is not null)
                    await ownDNS.DisposeAsync();
                throw;
            }

        }

        #endregion

        #region (private static) NewServer(...) / Listen(...)

        /// <summary>
        /// An ACME server of the state, with the settings of the options in the
        /// issuer's words.
        /// </summary>
        private static ACMEServer NewServer(BenchACMEIssuer    Issuer,
                                            ACMEState          State,
                                            ACMEValidator      Validator,
                                            ACMEServerOptions  Options)
        {

            if (!ACMEServerSettings.TryParse(Options.SettingsJSON(BenchACMEIssuer.Name), out var settings, out var error, Issuer))
                throw new InvalidOperationException($"The ACME settings of the test are not Hermod's: {error}");

            // Reached by HTTPS alone: every URL it hands out is of https.
            return new ACMEServer(Issuer,
                                  State,
                                  Validator,
                                  settings,
                                  Root: request => $"https://{request.Host}");

        }

        /// <summary>
        /// One of Hermod's HTTPS servers on the address and port - a port that a
        /// server before may hold still in its last moments is asked for again a
        /// while.
        /// </summary>
        private static async Task<HTTPServer> Listen(HermodIPAddress   Address,
                                                     IPPort            Port,
                                                     X509Certificate2  Certificate)
        {

            for (var attempt = 1; ; attempt++)
            {

                try
                {
                    return await HTTPServer.StartNew(IPAddress:                  Address,
                                                     TCPPort:                    Port,
                                                     ServerCertificateSelector:  (tcpServer, tcpClient) => Certificate);
                }
                catch (Exception) when (attempt < 40 && Port != IPPort.Zero)
                {
                    await Task.Delay(250);
                }

            }

        }

        #endregion

        #region NewExternalAccountKeyAsync()

        /// <inheritdoc/>
        public Task<(String KeyId, Byte[] MACKey)> NewExternalAccountKeyAsync()

            => state.TryNewExternalAccountKey("PKIConformance", "pkiconformance", out var key, out var error)
                   ? Task.FromResult((key.KeyId, key.MACKey))
                   : throw new InvalidOperationException($"Hermod's ACME server made no key of an external account binding: {error}");

        #endregion

        #region SignOutsideACMEAsync(params Names)

        /// <inheritdoc/>
        /// <remarks>
        /// A server certificate of the names; without names a client certificate,
        /// as the PKI signs one.
        /// </remarks>
        public Task<(Byte[] DER, AsymmetricAlgorithm Key)> SignOutsideACMEAsync(params String[] Names)
        {

            var (certificate, key) = issuer.SignOutside(Names);

            return Task.FromResult<(Byte[], AsymmetricAlgorithm)>((certificate.RawData, key));

        }

        #endregion

        #region RestartAsync(Unreadable = false) / WritesFail()

        /// <inheritdoc/>
        /// <remarks>
        /// A new state of the same file and a new ACME server of it, on a new
        /// HTTPS server at the same address and port; the issuer is the same.
        /// </remarks>
        public async Task RestartAsync(Boolean Unreadable = false)
        {

            await httpServer.DisposeAsync();

            if (Unreadable)
                File.WriteAllText(stateFile, "{ \"accounts\": [ spoilt");

            state       = new ACMEState(stateFile, options.Clock);
            server      = NewServer(issuer, state, validator, options);
            httpServer  = await Listen(listenOn, port, tlsCertificate);

            server.AttachTo(httpServer);

        }

        /// <inheritdoc/>
        /// <remarks>
        /// The state is written anew beside its file, as "accounts.json.tmp", and
        /// moved over it: a directory of that name fails every write.
        /// </remarks>
        public IDisposable WritesFail()
        {

            var blocker = stateFile + ".tmp";

            Directory.CreateDirectory(blocker);

            return new Undo(() => Directory.Delete(blocker));

        }

        private sealed class Undo(Action Action) : IDisposable
        {
            public void Dispose()
                => Action();
        }

        #endregion

        #region Accounts() / Issued() / CRL()

        /// <inheritdoc/>
        public IReadOnlyList<ServerAccount> Accounts()

            => [ .. state.Accounts().Select(account => new ServerAccount(
                                                           account.Id,
                                                           account.Status,
                                                           [ .. account.Contacts ],
                                                           account.JWK.Value<String>("kty") ?? "?",
                                                           account.JWK.Value<String>("kty") == "RSA"
                                                               ? ((account.JWK.Value<String>("n")?.Length ?? 0) * 3 / 4 * 8).ToString()
                                                               : account.JWK.Value<String>("crv"),
                                                           account.ExternalAccount,
                                                           RawACME.RawJWK.Parse(account.JWK.ToString()).Thumbprint)) ];

        /// <inheritdoc/>
        public IReadOnlyList<ServerIssued> Issued()

            => [ .. state.Accounts().
                          SelectMany(account => state.IssuedFor(account.Id)).
                          Select(issued => {
                              var (revoked, reason) = issuer.RevocationOf(issued.CertificateId);
                              // The server keeps what an order replaces by the issuer's
                              // fingerprint of the certificate; the interface speaks RFC 9773's.
                              var replaced          = issued.Replaces is not null ? issuer.CertificateOf(issued.Replaces) : null;
                              return new ServerIssued(issuer.CertificateOf(issued.CertificateId) ?? [],
                                                      issued.AccountId,
                                                      replaced is not null ? RawACME.RawARI.CertificateId(replaced) : issued.Replaces,
                                                      revoked,
                                                      revoked ? reason : null);
                          }) ];

        /// <inheritdoc/>
        /// <remarks>None: a CRL is the issuer's, and the bench's CA writes none.</remarks>
        public Byte[]? CRL()
            => null;

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop the server and take its directory away.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            await httpServer.DisposeAsync();

            validator.     Dispose();
            issuer.        Dispose();
            tlsCertificate.Dispose();

            if (ownDNS is not null)
                await ownDNS.DisposeAsync();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception e)
            {
                // A temporary directory that outlives one run is not worth failing it over.
                TestContext.Progress.WriteLine($"{directory} was left behind: {e.Message}");
            }

        }

        #endregion

    }

}
