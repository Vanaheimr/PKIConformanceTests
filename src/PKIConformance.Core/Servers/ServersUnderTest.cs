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
