using org.GraphDefined.Vanaheimr.Hermod.DNS;

namespace PKIConformance.Core.Servers;

/// <summary>
/// How a server under test is started.
/// </summary>
/// <param name="ReachableFromWsl">Listen on every address, so that a peer inside WSL reaches it - not only on loopback. The TLS certificate then names the address WSL reaches it at as well.</param>
/// <param name="ExternalAccountRequired">Open accounts only with an external account binding (RFC 8555, section 7.3.4).</param>
/// <param name="AllowedNames">The names and networks it signs for; every name where null.</param>
/// <param name="Challenges">The challenge types it offers; its default where null - of the PKI, http-01 and dns-01.</param>
/// <param name="HTTP01Port">The port http-01 asks at; 80 where null, as RFC 8555 has it.</param>
/// <param name="TermsOfService">The terms of service of the directory's meta data, which a new account then has to agree to.</param>
/// <param name="DNSClient">How it resolves every name - pointed at the suite's own authoritative server (PLAN.md, section 0.3). One of its own where null.</param>
/// <param name="Profiles">Named profiles of draft-ietf-acme-profiles, with how many days a certificate of each holds; none where null.</param>
/// <param name="DefaultProfile">Whether an order that names no profile is signed at all.</param>
/// <param name="Clock">The clock the server goes by - when orders, authorizations and nonces run out; the system's where null. A test that moves it moves the server's time, and only that.</param>
/// <param name="HTTP01HTTPSPort">The port of HTTPS a redirect of http-01 may lead to; 443 where null, as Let's Encrypt has it (T-S6).</param>
/// <param name="TLSALPN01Port">The port tls-alpn-01 asks at; 443 where null, as RFC 8737 has it - offered where <see cref="Challenges"/> names "tls-alpn-01".</param>
/// <param name="CAAIdentities">The domains CAA records name it by, as its directory's meta data says (RFC 8555, section 7.1.1; RFC 8659) - T-S2.</param>
/// <param name="NewOrdersPerAccount">How many new orders an account may place within a window, before they are refused as rateLimited (T-S4); no limit where null.</param>
/// <param name="AlternateChain">Whether what it signs has a second chain as well, to a second root, which it offers as "alternate" (RFC 8555, section 7.4.2; T-S3).</param>
/// <param name="RevocationAddresses">Whether what it signs names where a relying party asks whether it still holds - a CRL distribution point and an OCSP responder (RFC 5280, sections 4.2.1.13 and 4.2.2.1), at the server's own address.</param>
public sealed record ACMEServerOptions(Boolean                               ReachableFromWsl         = false,
                                       Boolean                               ExternalAccountRequired  = false,
                                       IReadOnlyList<String>?                AllowedNames             = null,
                                       IReadOnlyList<String>?                Challenges               = null,
                                       UInt16?                               HTTP01Port               = null,
                                       String?                               TermsOfService           = null,
                                       DNSClient?                            DNSClient                = null,
                                       IReadOnlyDictionary<String, Int32>?   Profiles                 = null,
                                       Boolean                               DefaultProfile           = true,
                                       TimeProvider?                         Clock                    = null,
                                       UInt16?                               HTTP01HTTPSPort          = null,
                                       UInt16?                               TLSALPN01Port            = null,
                                       IReadOnlyList<String>?                CAAIdentities            = null,
                                       RateLimit?                            NewOrdersPerAccount      = null,
                                       Boolean                               AlternateChain           = false,
                                       Boolean                               RevocationAddresses      = false);

/// <summary>
/// A rate limit: so many requests within a window.
/// </summary>
public sealed record RateLimit(Int32     Count,
                               TimeSpan  Window);
