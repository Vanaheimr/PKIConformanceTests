using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using PKIConformance.Core;
using PKIConformance.Core.Servers;

namespace PKIConformance.ACME.Validation.Tests;

/// <summary>
/// RFC 8737, tls-alpn-01: <i>"the ACME server ... initiates a TLS connection
/// on port 443 to a host with the domain name being validated ... The ACME
/// server MUST provide an ALPN extension with the single protocol name
/// "acme-tls/1" and an SNI extension containing only the domain name being
/// validated"</i>, and takes a certificate whose <i>"acmeIdentifier extension
/// ... MUST contain the SHA-256 digest [FIPS180-4] of the key authorization"</i>
/// - and of an address, RFC 8738, section 6, its reverse name as SNI.
/// </summary>
/// <remarks>
/// The trackers of ToDo T-S1. On a bench, port 443 is the host's port of
/// tls-alpn-01 the server was started with (<see cref="ValidationFixture.ALPNPort"/>).
/// </remarks>
[TestFixtureSource(typeof(ServersUnderTest), nameof(ServersUnderTest.All))]
[Property("RFC", "8737")]
public class TLSALPN01ValidationTests(String ServerName) : ValidationFixture(ServerName)
{

    private static readonly (String Type, String Value) Loopback4 = ("ip", "127.0.0.1");

    /// <summary>The reverse name of 127.0.0.1 (RFC 8738, section 6).</summary>
    private const String Reverse4 = "1.0.0.127.in-addr.arpa";

    /// <summary>
    /// A certificate of tls-alpn-01 (RFC 8737, section 3): self-signed, of
    /// the address alone, with the critical acmeIdentifier extension
    /// (id-pe-acmeIdentifier, 1.3.6.1.5.5.7.1.31) of the digest of the key
    /// authorization, as an OCTET STRING.
    /// </summary>
    private static X509Certificate2 ALPNCertificate(IPAddress  Address,
                                                    String     KeyAuthorization)
    {

        using var key     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var       request = new CertificateRequest("CN=acme-tls-alpn-01", key, HashAlgorithmName.SHA256);
        var       names   = new SubjectAlternativeNameBuilder();

        names.AddIpAddress(Address);
        request.CertificateExtensions.Add(names.Build());

        var digest        = new AsnWriter(AsnEncodingRules.DER);
        digest.WriteOctetString(SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)));
        request.CertificateExtensions.Add(new X509Extension(new Oid("1.3.6.1.5.5.7.1.31"), digest.Encode(), critical: true));

        using var made    = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));

        // Through PKCS #12, so that SChannel on Windows has a key it can use.
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);

    }

    /// <summary>
    /// A validation of tls-alpn-01 of 127.0.0.1, the certificate made of the
    /// key authorization by the test - or the tracker's failure, where the
    /// server offers none.
    /// </summary>
    private async Task<Validation> ValidateALPNAsync(Func<String, String> KeyAuthorizationOf)
    {
        try
        {
            return await ValidateAsync(Loopback4, "tls-alpn-01", (_, keyAuthorization) =>
                       Host.ProvisionALPN(Reverse4, ALPNCertificate(IPAddress.Loopback, KeyAuthorizationOf(keyAuthorization))));
        }
        catch (InvalidOperationException e) when (e.Message.Contains("offers no tls-alpn-01", StringComparison.Ordinal))
        {
            Assert.Fail($"T-S1: the server offers no tls-alpn-01 (RFC 8737) yet: {e.Message}");
            throw;
        }
    }


    /// <summary>
    /// ToDo T-S1: the certificate of the key authorization, served for the
    /// reverse name with "acme-tls/1", is taken - and was asked for that way.
    /// </summary>
    [Test]
    [Property("RFC", "8737 §3, 8738 §6")]
    [Property("Level", "MAY")]
    [Category(TestCategories.ToDo)]
    [Property("ToDo", "T-S1")]
    public async Task A_Certificate_Of_The_Key_Authorization_Is_Taken()
    {

        var validation = await ValidateALPNAsync(keyAuthorization => keyAuthorization);
        var handshakes = Host.ALPNHandshakes.ToArray();

        Assert.Multiple(() => {
            Assert.That(validation.Status,                                    Is.EqualTo("valid"),       $"{validation}; handshakes that failed: {String.Join(" | ", Host.FailedHandshakes)}");
            Assert.That(handshakes.Select(handshake => handshake.ServerName), Does.Contain(Reverse4),    "SNI: the reverse name of the address");
            Assert.That(handshakes.Select(handshake => handshake.Protocol),   Has.All.EqualTo("acme-tls/1"), "ALPN: acme-tls/1 alone");
        });

    }

    /// <summary>
    /// ToDo T-S1: a certificate of another key authorization is no proof.
    /// </summary>
    [Test]
    [Property("RFC", "8737 §3")]
    [Property("Level", "MUST")]
    [Category(TestCategories.ToDo)]
    [Property("ToDo", "T-S1")]
    public async Task A_Certificate_Of_Another_Key_Authorization_Is_No_Proof()
    {

        var validation = await ValidateALPNAsync(keyAuthorization => keyAuthorization + "x");

        Assert.Multiple(() => {
            Assert.That(Host.ALPNHandshakes.Select(handshake => handshake.ServerName).Concat(Host.FailedHandshakes), Is.Not.Empty, "the host was asked");
            Assert.That(validation.Status, Is.EqualTo("invalid"), validation.ToString());
        });

    }

}
