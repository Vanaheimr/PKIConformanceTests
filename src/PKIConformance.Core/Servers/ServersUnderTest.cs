namespace PKIConformance.Core.Servers;

/// <summary>
/// Every ACME server the server suites run against, by name - what a
/// <c>[TestFixtureSource]</c> hands each fixture.
/// </summary>
/// <remarks>
/// The PKI's, and since the server moved into Hermod (PLAN.md, section 7.1)
/// Hermod's with a CA of the bench: every server test runs against both
/// without being touched. The interop tests of real clients run against the
/// PKI alone (<see cref="OfInterop"/>) - Hermod's server in their matrix is
/// a step of its own.
/// </remarks>
public static class ServersUnderTest
{

    /// <summary>
    /// The PKI's ACME server.
    /// </summary>
    public const String PKI = "PKI";

    /// <summary>
    /// Hermod's ACME server, signing with the bench's CA.
    /// </summary>
    public const String Hermod = "Hermod";

    /// <summary>
    /// The names of every server under test.
    /// </summary>
    public static readonly IReadOnlyList<String> All = [ PKI, Hermod ];

    /// <summary>
    /// The servers the interop tests of real clients run against.
    /// </summary>
    public static readonly IReadOnlyList<String> OfInterop = [ PKI ];

    /// <summary>
    /// The servers that name a CRL and an OCSP responder in what they sign:
    /// what a relying party sees of a revocation is the PKI's alone. Hermod's
    /// server leaves both to its issuer, and the bench's CA of its fixture is
    /// no PKI (PLAN.md, section 7.1) - its fixture would be skipped, which the
    /// nightly's lanes of WSL count as red.
    /// </summary>
    public static readonly IReadOnlyList<String> OfRevocationStatus = [ PKI ];

    /// <summary>
    /// Start the server of the given name.
    /// </summary>
    public static async Task<IACMEServerUnderTest> StartAsync(String              Name,
                                                              ACMEServerOptions?  Options = null)

        => Name switch {
               PKI     => await PKIACMEServer.   StartAsync(Options),
               Hermod  => await HermodACMEServer.StartAsync(Options),
               _    => throw new ArgumentException($"There is no ACME server under test called '{Name}'.", nameof(Name))
           };

}
