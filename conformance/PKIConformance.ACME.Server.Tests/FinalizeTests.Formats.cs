using System.Text.RegularExpressions;

using NUnit.Framework;

using PKIConformance.Core.Scripted;

namespace PKIConformance.ACME.Server.Tests;

/// <summary>
/// RFC 8555, section 7.4.2: the formats of the certificate a client asks for
/// by its Accept header field. <i>"The ACME client MAY request other formats
/// by including an Accept header field [RFC7231] in its request. For example,
/// the client could use the media type "application/pkix-cert" [RFC2585] or
/// "application/pkcs7-mime" [RFC5751] to request the end-entity certificate in
/// DER format. Server support for alternate formats is OPTIONAL."</i>
/// </summary>
/// <remarks>
/// A server that has no other format may disregard the Accept header field
/// and send its default, or answer 406 (RFC 9110, section 12.5.1: the origin
/// server <i>"can either honor the header field by sending a 406 (Not
/// Acceptable) response or disregard the header field"</i>). What it must not
/// do is label one format as another, or send a format nobody asked for in
/// place of the default.
/// </remarks>
public partial class FinalizeTests
{

    #region The formats of the certificate (7.4.2)

    /// <summary>
    /// Section 7.4.2: <i>"The default format of the certificate is
    /// application/pem-certificate-chain (see Section 9)."</i> - what a
    /// request gets that accepts it, by its name as the RFC's example asks,
    /// or by accepting any type; the same chain as a request without Accept.
    /// </summary>
    [TestCase("application/pem-certificate-chain")]
    [TestCase("*/*")]
    [TestCase("application/pkix-cert;q=0.5, application/pem-certificate-chain")]
    [Property("RFC", "8555 §7.4.2, §9.1")]
    [Property("Level", "MUST")]
    public async Task An_Accept_Of_The_Default_Format_Is_The_PEM_Chain(String Accept)
    {

        var account  = await NewAccountAsync();
        var issued   = await Client.IssueAsync(account, Host, Loopback4);
        var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Accept);

        Assert.Multiple(() => {
            AssertStatus(answer, 200);
            Assert.That(answer.MediaType,                    Is.EqualTo("application/pem-certificate-chain"), answer.ToString());
            Assert.That(StrictChain().IsMatch(answer.Text),  Is.True,                                         $"strict PEM of RFC 7468, nothing else: {answer}");
            Assert.That(RawPEM(answer.Text),                 Is.EqualTo(issued.Chain),                        "the chain of a request without Accept");
        });

    }

    /// <summary>
    /// Section 7.4.2: <i>"the client could use the media type
    /// "application/pkix-cert" [RFC2585] or "application/pkcs7-mime" [RFC5751]
    /// to request the end-entity certificate in DER format. Server support
    /// for alternate formats is OPTIONAL."</i> - answered in that format, the
    /// end-entity certificate; or the default, as the default; or 406.
    /// </summary>
    [TestCase("application/pkix-cert")]
    [TestCase("application/pkcs7-mime")]
    [Property("RFC", "8555 §7.4.2; 9110 §12.5.1")]
    [Property("Level", "MAY")]
    public async Task An_Accept_Of_A_DER_Format_Is_The_End_Entity_Certificate_Or_The_Default(String Format)
    {

        var account  = await NewAccountAsync();
        var issued   = await Client.IssueAsync(account, Host, Loopback4);
        var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Format);

        if (answer.Status == 406)
            Assert.Pass($"not acceptable, as RFC 9110 allows: {answer}");

        AssertStatus(answer, 200);

        if (answer.MediaType == "application/pem-certificate-chain")
        {
            Assert.That(RawPEM(answer.Text), Is.EqualTo(issued.Chain), $"the default, as the default: {answer}");
            return;
        }

        Assert.That(answer.MediaType, Is.EqualTo(Format), $"the format asked for, or the default: {answer}");

        if (Format == "application/pkix-cert")
            Assert.That(answer.Body, Is.EqualTo(issued.LeafDER), "the end-entity certificate, DER (RFC 2585)");

        else
            Assert.That(Contains(answer.Body, issued.LeafDER), Is.True, "a PKCS #7 of the end-entity certificate, DER (RFC 5751)");

    }

    /// <summary>
    /// Section 7.4.2: <i>"For formats that can only express a single
    /// certificate, the server SHOULD provide one or more "Link: rel="up""
    /// header fields pointing to an issuer or issuers so that ACME clients can
    /// build a certificate chain"</i>.
    /// </summary>
    [TestCase("application/pkix-cert")]
    [TestCase("application/pkcs7-mime")]
    [Property("RFC", "8555 §7.4.2")]
    [Property("Level", "SHOULD")]
    public async Task A_Single_Certificate_Links_Up_To_Its_Issuer(String Format)
    {

        var account  = await NewAccountAsync();
        var issued   = await Client.IssueAsync(account, Host, Loopback4);
        var answer   = await Client.PostAsGetAsync(account, issued.CertificateURL, Format);

        if (answer.Status != 200 || answer.MediaType != Format)
            Assert.Pass($"not served as {Format}: {answer}");

        Assert.That(answer.LinksOf("up"), Is.Not.Empty, answer.ToString());

    }

    /// <summary>
    /// The certificates of a PEM text, DER, in their order.
    /// </summary>
    private static IReadOnlyList<Byte[]> RawPEM(String Text)

        => [.. Regex.Matches(Text, "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", RegexOptions.Singleline).
                     Select(match => Convert.FromBase64String(Regex.Replace(match.Groups[1].Value, @"\s", "")))];

    /// <summary>
    /// Whether the octets are found in the body.
    /// </summary>
    private static Boolean Contains(Byte[] Body, Byte[] Octets)
        => Body.AsSpan().IndexOf(Octets) >= 0;

    #endregion

}
