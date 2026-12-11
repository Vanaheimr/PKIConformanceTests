using System.Reflection;
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using PKINode      = cloud.charging.open.PKI.PKI;
using ACMESettings = cloud.charging.open.PKI.Enrollment.ACMESettings;

namespace PKIConformance.Core.Servers;

/// <summary>
/// The PKI's ACME server: a PKI started in this process, as PKITests starts
/// one - a root, a sub-CA below it that ACME signs with, and the ACME
/// settings of the test - over HTTPS with a certificate of the bench.
/// </summary>
/// <remarks>
/// The PKI is started with nothing of its own on disk but in a directory of
/// its own below the temporary directory, and with the time servers of a node
/// switched off: a test is not to wait for the network.
/// </remarks>
public sealed class PKIACMEServer : IACMEServerUnderTest
{

    #region Data

    /// <summary>
    /// No time servers: a node asks the legal ones by default.
    /// </summary>
    private const String NoTimeServers = """{ "nts": { "groups": { "legal": { "enabled": false } } } }""";

    private readonly String                directory;
    private readonly Func<IPPort, PKINode>  make;
    private readonly IPPort                port;
    private readonly String                issuerId;
    private readonly Scripted.ScriptedDNSServer? ownDNS;
    private          PKINode               pki;

    #endregion

    #region Properties

    /// <inheritdoc/>
    public String  Name                 { get; }

    /// <inheritdoc/>
    public Uri     DirectoryURL         { get; }

    /// <inheritdoc/>
    public Uri?    DirectoryURLFromWsl  { get; }

    /// <inheritdoc/>
    public BenchTLS TLS                 { get; }

    /// <inheritdoc/>
    public String  IssuingRootPEM       { get; }

    /// <summary>
    /// The PKI itself, for what a test arranges beyond ACME - never for what
    /// it judges.
    /// </summary>
    public PKINode PKI
        => pki;

    #endregion

    #region Constructor(s)

    private PKIACMEServer(String                 Directory,
                          Func<IPPort, PKINode>  Make,
                          PKINode                PKI,
                          BenchTLS               TLS,
                          String                 IssuingRootPEM,
                          String                 IssuerId,
                          String?                WslHost,
                          Scripted.ScriptedDNSServer? OwnDNS)
    {

        this.ownDNS          = OwnDNS;

        this.directory       = Directory;
        this.make            = Make;
        this.pki             = PKI;
        this.port            = PKI.HTTPPort;
        this.TLS             = TLS;
        this.IssuingRootPEM  = IssuingRootPEM;
        this.issuerId        = IssuerId;

        var port             = PKI.HTTPPort.ToUInt16();

        this.DirectoryURL    = new Uri($"https://127.0.0.1:{port}/acme/directory");
        this.Name            = Revisions.PKI;

        if (WslHost is not null)
            this.DirectoryURLFromWsl = new Uri($"https://{WslHost}:{port}/acme/directory");

    }

    #endregion


    #region StartAsync(Options = null)

    /// <summary>
    /// Start a PKI whose ACME server signs as the options say.
    /// </summary>
    public static async Task<PKIACMEServer> StartAsync(ACMEServerOptions? Options = null)
    {

        Options ??= new ACMEServerOptions();

        var directory = Path.Combine(Path.GetTempPath(), "pkiconformance-" + Guid.NewGuid().ToString("N")[..12]);
        Directory.CreateDirectory(directory);

        var configFile = Path.Combine(directory, WWCPConfigFile.DefaultFileName);
        File.WriteAllText(configFile, NoTimeServers);

        // Where a peer inside WSL reaches this process: the Windows host behind
        // WSL's NAT, or the one loopback natively. Named in the TLS certificate.
        var wslHost    = Options.ReachableFromWsl ? Wsl.WindowsHostAddress : null;
        var tls        = BenchTLS.Create(directory, [ "127.0.0.1", "::1", "localhost", .. wslHost is null ? Array.Empty<String>() : [ wslHost ] ]);

        // Every name the PKI resolves - of http-01 as well, since T-S5 - it
        // resolves through its DNSClient: where a test names none, one of a
        // name server of the bench's own, which knows the names of the bench
        // (PLAN.md, section 0.3) - never the system's.
        var ownDNS     = Options.DNSClient is null ? new Scripted.ScriptedDNSServer().AddBenchNames() : null;
        var dnsClient  = Options.DNSClient ?? ownDNS!.NewDNSClient();

        // A PKI on the port, of the directory - the first, and each after a
        // restart, which finds there what the one before kept.
        PKINode Make(IPPort Port)

            => new (HTTPHostname:    Options.ReachableFromWsl ? IPv4Address.Any : IPv4Address.Localhost,
                    HTTPPort:        Port,
                    AccountsPath:    Path.Combine(directory, "accounts"),
                    ConfigFile:      new WWCPConfigFile(configFile),
                    DNSClient:       dnsClient,
                    TimeProvider:    Options.Clock,
                    LogToConsole:    false,
                    BridgeDebugLog:  false,
                    Web:             new WebConfiguration(TLS: new WebTLSConfiguration(new WebCertificateSource(tls.FullChainFile, tls.PrivateKeyFile))));

        var pki = await TestPorts.StartedOnFreshPorts(() => Make(TestPorts.Free()));

        try
        {

            if (!pki.Store.TryCreateRootCA(new SubjectName("PKIConformance ACME Root"), KeyAlgorithm.ECC_P256, 365, null, null, null, out var root, out var error, out _))
                throw new InvalidOperationException($"The root CA of the test could not be made: {error}");

            if (!pki.Store.TryIssue(root!.Id, null, CertificateProfile.SubCA, new SubjectName("PKIConformance ACME Sub"), KeyAlgorithm.ECC_P256, 300, [], null, null, null,
                                    out var sub, out error, out _))
                throw new InvalidOperationException($"The sub-CA of the test could not be made: {error}");

            // A second root, which cross-signs the sub-CA: what ACME signs
            // has a chain to either root, as Let's Encrypt's had to ISRG Root
            // X1 and to IdenTrust's DST Root CA X3.
            if (Options.AlternateChain)
            {

                if (!pki.Store.TryCreateRootCA(new SubjectName("PKIConformance ACME Root Alternate"), KeyAlgorithm.ECC_P256, 365, null, null, null, out var alternateRoot, out error, out _))
                    throw new InvalidOperationException($"The second root CA of the test could not be made: {error}");

                if (!pki.Store.TryCrossSign(sub!.Id, alternateRoot!.Id, null, 300, "PKIConformance", out _, out error, out _))
                    throw new InvalidOperationException($"The sub-CA of the test could not be cross-signed: {error}");

            }

            if (!ACMESettings.TryParse(SettingsOf(Options, sub!.Id), out var acme, out error))
                throw new InvalidOperationException($"The ACME settings of the test are not the PKI's: {error}");

            if (!pki.TrySetACME(acme!, out error))
                throw new InvalidOperationException($"The PKI took no ACME settings: {error}");

            // Where a relying party asks whether a certificate still holds: the
            // PKI's own address, which what it signs from now on names as where
            // its CRL and its OCSP responder are.
            if (Options.RevocationAddresses &&
                !pki.TrySetPublicURL($"https://127.0.0.1:{pki.HTTPPort.ToUInt16()}", out error))
                throw new InvalidOperationException($"The PKI took no address of its own: {error}");

            return new PKIACMEServer(directory,
                                     Make,
                                     pki,
                                     tls,
                                     pki.Store.CertificatePEM(root.Id) ?? throw new InvalidOperationException("The root CA of the test has no PEM."),
                                     sub.Id,
                                     wslHost,
                                     ownDNS);

        }
        catch
        {
            await pki.DisposeAsync();
            if (ownDNS is not null)
                await ownDNS.DisposeAsync();
            throw;
        }

    }

    #endregion

    #region (private static) SettingsOf(Options, IssuerId)

    /// <summary>
    /// The options in the words of the "acme" section of the PKI.
    /// </summary>
    private static JObject SettingsOf(ACMEServerOptions  Options,
                                      String             IssuerId)
    {

        var json = Options.DefaultProfile
                       ? new JObject(new JProperty("issuer", IssuerId))
                       : [];

        if (Options.Profiles is not null)
            json["profiles"] = new JObject(Options.Profiles.Select(profile => new JProperty(profile.Key, new JObject(
                                                                                    new JProperty("issuer",       IssuerId),
                                                                                    new JProperty("validDays",    profile.Value),
                                                                                    new JProperty("description",  $"{profile.Value} days.")))));

        if (Options.ExternalAccountRequired)
            json["externalAccountRequired"] = true;

        if (Options.AllowedNames is not null)
            json["allowedNames"]   = new JArray(Options.AllowedNames);

        if (Options.Challenges is not null)
            json["challenges"]     = new JArray(Options.Challenges);

        if (Options.HTTP01Port is UInt16 port)
            json["http01Port"]     = port;

        if (Options.TermsOfService is not null)
            json["termsOfService"] = Options.TermsOfService;

        if (Options.HTTP01HTTPSPort is UInt16 httpsPort)
            json["http01HTTPSPort"] = httpsPort;

        if (Options.TLSALPN01Port is UInt16 alpnPort)
            json["tlsAlpn01Port"]   = alpnPort;

        if (Options.CAAIdentities is not null)
            json["caaIdentities"]   = new JArray(Options.CAAIdentities);

        if (Options.NewOrdersPerAccount is RateLimit limit)
            json["rateLimits"]      = new JObject(new JProperty("newOrdersPerAccount", new JObject(new JProperty("count",   limit.Count),
                                                                                                    new JProperty("seconds", (Int32) limit.Window.TotalSeconds))));

        return json;

    }

    #endregion

    #region NewExternalAccountKeyAsync()

    /// <inheritdoc/>
    public Task<(String KeyId, Byte[] MACKey)> NewExternalAccountKeyAsync()

        => pki.ACMEState.TryNewExternalAccountKey("PKIConformance", "pkiconformance", out var key, out var error)
               ? Task.FromResult((key.KeyId, key.MACKey))
               : throw new InvalidOperationException($"The PKI made no key of an external account binding: {error}");

    #endregion

    #region SignOutsideACMEAsync(params Names)

    /// <inheritdoc/>
    /// <remarks>
    /// A server certificate of the names; without names a client certificate,
    /// as the PKI gives a server certificate its commonName where it looks
    /// like a host name and none is named.
    /// </remarks>
    public Task<(Byte[] DER, AsymmetricAlgorithm Key)> SignOutsideACMEAsync(params String[] Names)
    {

        if (!pki.Store.TryIssue(issuerId, null, Names.Length > 0 ? CertificateProfile.Server : CertificateProfile.Client,
                                new SubjectName("PKIConformance outside ACME"), KeyAlgorithm.ECC_P256, 30, Names, null, null, "PKIConformance",
                                out var certificate, out var error, out _))
            throw new InvalidOperationException($"The PKI signed nothing outside ACME: {error}");

        using var x509 = pki.Store.Load(certificate.Id)  ?? throw new InvalidOperationException("The PKI has no certificate of what it signed.");
        var keyPEM     = pki.Store.PrivateKeyPEM(certificate.Id) ?? throw new InvalidOperationException("The PKI has no key of what it signed.");
        var key        = ECDsa.Create();

        key.ImportFromPem(keyPEM);

        return Task.FromResult<(Byte[], AsymmetricAlgorithm)>((x509.RawData, key));

    }

    #endregion

    #region RestartAsync(Unreadable = false) / WritesFail()

    /// <summary>
    /// The file the PKI keeps the accounts of ACME, the keys of external
    /// account bindings and what ACME signed in. Orders, authorizations and
    /// nonces it keeps in memory alone.
    /// </summary>
    private String StateFile
        => Path.Combine(pki.Store.Directory, "acme", "accounts.json");

    /// <inheritdoc/>
    /// <remarks>
    /// A new PKI of the same directory and configuration, on the same port:
    /// its CAs, its ACME settings and the state file are read again. The
    /// port is the one the PKI before held, and may be in its last moments
    /// still: it is asked for again a while.
    /// </remarks>
    public async Task RestartAsync(Boolean Unreadable = false)
    {

        var stateFile = StateFile;

        await pki.DisposeAsync();

        if (Unreadable)
            File.WriteAllText(stateFile, "{ \"accounts\": [ spoilt");

        for (var attempt = 1; ; attempt++)
        {

            var node = make(port);

            try
            {
                await node.Start();
                pki = node;
                return;
            }
            catch (PortUnavailableException) when (attempt < 40)
            {
                await node.DisposeAsync();
                await Task.Delay(250);
            }
            catch
            {
                await node.DisposeAsync();
                throw;
            }

        }

    }

    /// <inheritdoc/>
    /// <remarks>
    /// The PKI writes the state file anew beside it, as "accounts.json.tmp",
    /// and moves that over it: a directory of that name, which no file can
    /// be written as, fails every write - on Windows and on Linux alike, and
    /// whoever the test runs as.
    /// </remarks>
    public IDisposable WritesFail()
    {

        var blocker = StateFile + ".tmp";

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

        => [ .. pki.ACMEState.Accounts().Select(account => new ServerAccount(
                                                               account.Id,
                                                               account.Status,
                                                               [ .. account.Contacts ],
                                                               account.JWK.Value<String>("kty") ?? "?",
                                                               account.JWK.Value<String>("kty") == "RSA"
                                                                   ? (Base64UrlLength(account.JWK.Value<String>("n")) * 8).ToString()
                                                                   : account.JWK.Value<String>("crv"),
                                                               account.ExternalAccount,
                                                               RawACME.RawJWK.Parse(account.JWK.ToString()).Thumbprint)) ];

    /// <inheritdoc/>
    public IReadOnlyList<ServerIssued> Issued()

        => [ .. pki.ACMEState.Accounts().
                              SelectMany(account => pki.ACMEState.IssuedFor(account.Id)).
                              Select(issued => {
                                  using var certificate = pki.Store.Load(issued.CertificateId);
                                  var revocation        = pki.Store.RevocationOf(issued.CertificateId);
                                  // The PKI keeps what an order replaces by its own identifier of
                                  // the certificate; the interface speaks RFC 9773's.
                                  using var replaced    = issued.Replaces is not null ? pki.Store.Load(issued.Replaces) : null;
                                  return new ServerIssued(certificate?.RawData ?? [],
                                                          issued.AccountId,
                                                          replaced is not null ? RawACME.RawARI.CertificateId(replaced.RawData) : issued.Replaces,
                                                          revocation is not null,
                                                          revocation is not null ? (Int32) revocation.Reason : null);
                              }) ];

    /// <inheritdoc/>
    public Byte[]? CRL()
        => pki.Store.CRL(issuerId);

    private static Int32 Base64UrlLength(String? Text)
    {
        if (Text is null)
            return 0;
        var octets = Text.Length * 3 / 4;
        // An RSA modulus is sent without leading zero octets (RFC 7518, section 6.3.1.1).
        return octets;
    }

    #endregion

    #region DisposeAsync()

    /// <summary>
    /// Stop the PKI and take its directory away.
    /// </summary>
    public async ValueTask DisposeAsync()
    {

        await pki.DisposeAsync();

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
