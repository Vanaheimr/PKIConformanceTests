using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PKIConformance.Core
{

    /// <summary>
    /// A server certificate of a TLS server of the bench that nobody is to
    /// trust: self-signed, of "localhost", with its private key - what one of
    /// Hermod's HTTPS servers shows to every handshake but one of tls-alpn-01.
    /// </summary>
    public static class SelfSignedServerCertificate
    {

        /// <summary>A new one, valid for a day.</summary>
        public static X509Certificate2 Create()
        {

            using var key   = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request     = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            var names       = new SubjectAlternativeNameBuilder();

            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            // Exported and read again: SslStream on Windows wants a key it can
            // find in a store, not an ephemeral one.
            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);

        }

    }

}
