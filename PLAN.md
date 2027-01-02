# PKI ACME Conformance & Interoperability Test Suite — Plan

Goal: an independent .NET 11 test solution that measures both ends of ACME
(RFC 8555) as this family implements them:

- **Hermod's ACME client** (`libs/Hermod/Hermod/ACME`: `ACMEClient`,
  `ACMECertificateManager`, `HTTP01ChallengeResponder`, `DNS01ChallengeResponder`),
- **the PKI's ACME server** (`libs/PKI/PKI`: `HTTPAPI/PKIHTTPAPI.ACME.cs`,
  `Enrollment/ACMEJWS.cs`, `ACMEState.cs`, `ACMEValidator.cs`, `ACMESettings.cs`),

against RFC 8555 and its extensions, and validates them against real-world
implementations: **certbot, lego, acme.sh** (and more) as clients of the PKI,
and **Pebble, step-ca, Boulder** as servers for Hermod.

The suite lives *outside* both repositories (Hermod, PKI and their dependencies
are consumed as git submodules under `libs/`), so it can act as an unbiased
referee and be run against any revision of either.

Status legend: ✅ done · 🔶 in progress · ⬜ planned · 📋 optional / documented only

---

## 0. Decisions (2026-11-26)

1. **All submodules the PKI needs are here**: Styx, Hermod, Norn, Urdr, PKI,
   WWCP_Node, WWCP_Core — pinned to the same commits as `PKICLI`, which builds
   with exactly this set. ✅
2. **The ACME server moves from the PKI into Hermod.** Hermod then holds both
   ends of ACME; the PKI keeps its CAs, its settings and its JSON API and plugs
   its CA into Hermod's server as the issuer. The suite does not wait for this:
   every server test talks to an `IACMEServerUnderTest`, implemented today by
   the in-process PKI (`PKIACMEServer`) and after the move also by Hermod's
   server with a CA of the test (`HermodACMEServer`), the PKI then being one
   issuer among others. With both ends in one library, principle 1 matters
   more, not less. (§7, phase M)
3. **Every name is resolved through Hermod's `DNSClient`** — never through the
   operating system. That covers the validator's http-01 (today the OS
   resolver via `HttpClient`), dns-01 (already the node's `DNSClient`), and the
   ACME client's own connections to the directory. The suite points that
   `DNSClient` at its own authoritative server (BIND or `pebble-challtestsrv`),
   so names like `www.acme.test` work without `/etc/hosts`. The PKI's
   validator does so since T-S5, Hermod's client connections since T-C11.
4. **Missing features are ToDos, not findings** (§2.4). Each ToDo gets tracker
   tests tagged `ToDo` that go green the day it is implemented; a finding is
   reserved for something implemented that deviates from the RFC.
5. Open: Let's Encrypt staging (needs a public name and a DNS API).
6. **certbot and acme.sh gate in both tiers** (decided 2026-11-27): Debian's
   packages and the pinned upstream versions beside them, as Pebble 2.6.0
   and 2.10.3 do - upstream has the cells Debian's lack (§6).

### Learned in phase 0

- **WSL → Windows is closed.** Under WSL's NAT the Windows firewall does not
  let a peer inside WSL reach a server of the Windows test process
  (`curl` exit 28 to `172.23.32.1`). The interop tests then skip with that
  reason; `build/test-in-wsl.sh` runs the suite natively inside WSL from a
  copy of the checkout in the Linux file system instead, which is also what
  the nightly does on Debian.
- **`Directory.Build.rsp`, not props.** Only Hermod and Styx import a
  `Directory.Build.props` from above; the PKI, Norn, Urdr and WWCP_* do not.
  `-p:SkipFrontendBuild=true` in `Directory.Build.rsp` reaches all of them as
  one global property.
- **A shadowed certbot.** On the development WSL a `cryptography` 50.0.0
  installed by pip under `/usr/local/lib/python3.13/dist-packages` shadows
  Debian's 43.0.0, and Debian's certbot 4.0.0 dies on import
  (`module 'lib' has no attribute 'GEN_EMAIL'`). Not the suite's to change;
  the certbot peer will run from a venv of its own (upstream tier) or with
  `/usr/local` taken off its path. A clean Debian 13 (CI) is not affected.
- **lego 5.7.0 has ML-DSA account keys** (`MLDSA44/65/87`), which RFC 8555
  does not know: a free negative test of section 6.2 for every server. The
  PKI refuses them as `badSignatureAlgorithm`, as it should.
- **lego 5 speaks HTTPS only** ("HTTPS is required"), as RFC 8555 §6.1 asks.
  Every server under test is therefore started with HTTPS by a certificate of
  the bench (`BenchTLS`, made with .NET alone, not by the PKI under test), and
  the peers trust the bench's root (`LEGO_CA_CERTIFICATES`, later
  `REQUESTS_CA_BUNDLE` for certbot and `--ca-bundle` for acme.sh).
- **lego 5 always makes a new key on `accounts register`**, and keeps the
  account as `registration.accountURL`/`status`/`contact`/`orders` in
  `account.json` (lego 4 had `registration.uri` and `.body`). "The same key
  finds the same account" (§7.3.1) is therefore a test of `RawACMEClient`
  (phase 2), not of lego.

### Learned in phase 2

- **The PKI's dns-01 never worked** (V-1): Hermod's `DomainName.Parse` is a
  host name's parser and refuses `_acme-challenge`. Phase 1's codec test had
  replaced `LookupTXT` and could not see it. A validator is tested against a
  name server - the bench's, through the server's own `DNSClient` - never
  against a delegate.
- **A negative validation test proves nothing by itself**: a validator that
  never asks refuses every answer, the wrong ones among them. Every negative
  test of http-01 and dns-01 also asserts that the host or the name server
  was asked.
- **One finding, one platform**: `ECDsa.Create(ECParameters)` checks the
  point on Linux (OpenSSL) and not on Windows (CNG), so a "jwk" off its curve
  is badPublicKey on one leg and 500 on the other (S-3). Both legs matter.
- **`System.Buffers.Text.Base64Url` takes padding** (S-1). The decoder RFC
  8555, section 5 asks for has to be written, as `RawBase64Url` is.
- **Hermod's HTTP server answers a method without a handler itself** - 405 and
  a JSON of its own - where ACME wants a problem document of the type
  "malformed" (S-4), and refuses the POST-as-GET of the directory (S-5).
- **The bench**: `ScriptedChallengeHost` (HTTP/1.1 on a `TcpListener`, on
  127.0.0.1 and ::1 at one port, the server's `http01Port` pointed at it),
  `ScriptedDNSServer` (UDP, the server's resolver through Hermod's
  `DNSClient`), and every name proven by http-01 an address of RFC 8738, which
  needs no resolution. `BenchNameServerTests` proves the name server answers
  what dns-01 needs, so that a red dns-01 test is red at the server.

### Learned in phase 3

- **The client's findings are of exactness and of distrust.** Hermod's client
  does every flow right, against a server that is strict where the RFC is;
  what it gets wrong is taking the server's strings as `System.Uri` and
  writing them out re-encoded (C-2), taking a nonce from the pool where the
  RFC names the one to take (C-3), and believing what a server sends: a
  Replay-Nonce of any shape (C-4), a chain with a private key in it (C-1, the
  key replacement attack of RFC 8555, section 11.4 - into fullchain.pem by
  the manager).
- **`CertificateRequest.LoadSigningRequest` reads no extensions** of a CSR
  unless told (`UnsafeLoadCertificateExtensions`); the bench first found no
  names in any CSR, and refused all of them as badCSR. A bench is tested
  against a client of the suite's own first: `BenchACMEServerTests`.
- **A clock that moves only when it is waited on stands still at a wait of
  less than a millisecond**: .NET's `Task.Delay` returns from one at once,
  without a timer. Hermod's manager, due in a few microseconds, then looks at
  the window 25 000 times in 15 s - as it would on a `FakeTimeProvider`. With
  the system clock time passes anyway, so it is no finding; `BenchClock`
  moves a millisecond at every reading, as a real one does.
- **The bench**: `ScriptedACMEServer` (RFC 8555 strict: Content-Type, the
  flattened JWS, nonces, "url" by string, signatures by RawACME; http-01
  asked at the client's port with the name as the Host, dns-01 read from a
  zone the client's responder writes; issuance by `BenchCA`, .NET alone;
  every request kept, every answer replaceable), `BenchClock` (every wait
  written down, none taken).

### Learned in phase 4

- **Five clients of other hands find nothing new in the PKI's server.**
  Every cell they have is green - accounts, EAB, contacts, key rollover,
  http-01 of names and addresses, every key, sixteen names, own CSRs,
  profiles, renewal with "replaces", revocation by account and by key, the
  CRL, the refusals - except dns-01, at V-1. What phase 2 found the hostile
  client finds; the friendly ones never send it.
- **The names of the bench without root.** The PKI resolves http-01
  through its DNSClient since T-S5 - a name server of the bench's own, or
  BIND, both with the names of the bench - but a client or its hook may
  resolve a name of its order itself: `build/bench-namespace.sh` runs the
  tests in a user and mount namespace of their own with an /etc/hosts of
  their own (unshare, no root). The same namespace lets the bench lay a CA bundle over the
  system's for uacme, which takes no CA file. Inside, the user is "root",
  and /tmp of the real root is nobody's: the run gets a TMPDIR of its own.
- **`named -g` ignores the logging of its configuration** and sends all to
  stderr; `-f` keeps it. The first run saw no TXT record of any client,
  which BIND had taken all along - a bench is tested first
  (`BenchInteropTests`).
- **What the versions of Debian 13 lack** is a grey cell, without a test:
  certbot 4.0.0 has no IP identifiers and no ARI, acme.sh 3.1.1 and
  dehydrated 0.7.2 neither profiles nor ARI, uacme 1.7.6 reads ARI's
  window and sends no "replaces", lego 5.7.0 neither updates nor
  deactivates an account. dehydrated 0.7.2 orders an address as a "dns"
  identifier, which the PKI rightly refuses as malformed.
- **The PKI keeps "replaces" by its own identifier of the certificate**;
  the bench speaks RFC 9773's (`ServerIssued.Replaces`).

### Learned in phase 5

- **Four servers of other hands find two findings in Hermod, both known
  or small.** Every cell the servers have is green - accounts, EAB,
  http-01 by Hermod's own responder, dns-01 by its own, wildcards,
  addresses, every key, Pebble's storms of badNonce and its chains of every
  length, profiles, ARI and "replaces", revocation, the manager end to end
  - except C-7, which Pebble 2.10.3 and Boulder both see (a profile they
  do not advertise is asked for), and the one new finding of the round:
  the manager's privkey.pem ends without a newline, where certbot's ends
  with one (M-4). What phase 3's strict server found, the real ones do not
  trip over: their URLs need no re-encoding (C-2), and a sequential client
  never has more than one nonce in its pool (C-3).
- **The recording is the client's own HttpClient handler**, not a proxy:
  `RecordingHandler` is handed to `ACMEClient` as its `HttpMessageHandler`,
  keeps every exchange, and `WireForm` judges them by RawACME afterwards -
  TLS needs no terminating in between. The judge is tested first, against
  RawACMEClient and a recording with a nonce used twice and a GET of an
  order (`BenchServerInteropTests`).
- **Boulder validates http-01 at port 80, and nothing moves it**
  (`va.newDefaultPortConfig`). Its challtestsrv resolves every name to a
  forwarder of the bench on its "public" network - a container of Boulder's
  own tools image, python3 and no socat in it - that hands each connection
  to Hermod's responder on the host. Its policy wants public suffixes and
  counts certificates by registered domain: random names below "le.wtf",
  which its test configuration exempts; an address only in "shortlived",
  and only a public one - and no more than two certificates of one set of
  identifiers in three hours, so the forwarder takes an address of its own
  at every start. Vitess takes longer to become healthy the first time than
  compose waits; the second `up` finds it so. On a busy disk none did: its
  MySQL was killed while it set up its data, and never got along with the
  half of them; since 2027-01-02 they lie in memory. Its CA gives the linter,
  pkimetal, two seconds, which takes half a minute for its first certificate:
  the tests wait until it answers in time. And `compose down` keeps the
  volumes, on which Boulder's MTC log does not start again ("tile exists"):
  the stack is taken down with them, before a start and after the tests.
- **Pebble 2.10.3 refuses a request without a User-Agent** (RFC 8555,
  section 6.1, a MUST of the client); 2.6.0 did not. Hermod sends one; the
  bench's own HttpClients did not, until its tests said so.
- **pebble-challtestsrv renamed `-dns01` to `-dnsserver`** after 2.6.0, and
  Pebble replaced its one validity period by profiles in 2.7.0 - Debian's
  and upstream's are started by what each knows.
- **step-ca's CRL has an issuing distribution point, its certificates no
  distribution point to match it**: "different CRL scope" to `openssl verify
  -crl_check`. Its CRL is judged by its signature and its entries instead -
  step-ca's own business, no finding of anybody here.
- **A test must not skip what the server cannot do**, nor assume it: Debian's
  Pebble 2.6.0 moves the window of a revoked certificate into the past as
  2.10.3 and Boulder do, so the manager's renewal by ARI is a cell of all
  three; step-ca has no ARI, and its cell is the manager's own third of the
  lifetime.

### Learned in phase 6

- **A TRX file keeps a test's output, and nothing else of NUnit's**:
  neither categories nor properties. So every interop test names its cell
  by `[Cell(InteropCells.…)]`, and its fixture's SetUp writes a line of it
  into the test's output - matrix, peer and version, the PKI's or Hermod's
  commit, the cell, the finding or ToDo of a red one - which `InteropReport`
  reads back. A fixture that skips in its OneTimeSetUp never reaches that
  SetUp: its tests are counted as "not attributed", never dropped.
- **acme.sh deletes a certificate it revoked itself**, and then has nothing
  to ask the window of ARI for: its renewal by the window is tested with a
  certificate the CA revoked - by the certificate's own key, out of band, as
  in the incident ARI is for.
- **certbot asks ARI first and OCSP second**, and renews for either: its
  test of the window is green only where its log shows the renewal-info
  asked and no renewal for a revocation.
- **certbot from PyPI by its hashes**: the venv's 19 packages pinned in
  `certbot-requirements.txt` with every SHA-256 PyPI publishes for each
  version (as `pip-compile --generate-hashes` would), so that the one file
  installs on any Python and platform the wheels exist for.
- **WSL's bash reads the `|` of a `dotnet test --filter` as a pipe** when
  the command comes through `wsl` itself: such a run goes into a script.
- **Boulder's identifier policy forbids addresses of its own "public"
  network**: 64.112.117.66 and .68 to .71 (`test/ident-policy.yaml`). The
  forwarder's address of phase 5, drawn from .10 to .120, drew .68 in the
  first Boulder run of phase 6 - "forbidden by policy", a red test of the
  bench, not of Hermod. It is drawn below .64 now.
- **The first nightly was red at its check of skips** (scheduled, on the
  commit of phase 4): a Debian container of CI has no user namespace of its
  own and no CAP_SYS_ADMIN, so `mount --bind` of uacme's CA bundle failed
  (exit 32) and every test of uacme skipped. There the bundle is written in
  place now - as `bench-namespace.sh` writes /etc/hosts there: root, and
  thrown away after the run; a developer's WSL keeps the overlay.
- **A check of skips must survive none**: `grep -o` of no match ends 1,
  and under the `bash -e -o pipefail` of a step the count of a run with no
  skip failed the step - Boulder's first lane on GitHub, 19 of 19 green, was
  red for it. The grep is `|| true` now.

### Learned in phase 7

- **A fuzzer finds, a test pins**: every kind of wrong answer the fuzzer
  turned up got a test of its own, red, before it became a finding - and
  the fuzzer then knows it (`FuzzTests.Known`), so that it gates on every
  other path and stays green of the known ones. Seeded by the case's name
  (FNV-1a: `String.GetHashCode` changes with every process), so that the
  change it reports is the reproduction.
- **Newtonsoft's `JsonConvert.DeserializeObject` closes what a text leaves
  open**: an object cut short of its brace is an object to it, and a NUL
  between tokens is whitespace (S-17). `JObject.Parse` refuses the first.
- **`System.Buffers.Text.Base64Url` takes whitespace as it takes padding**
  (S-14, S-1): a signature with a space in it verifies, as the signing
  input is the text of the protected header and the payload alone.
- **CNG throws what OpenSSL does not**: `CertificateRequest.LoadSigningRequest`
  of a point off its curve is a PlatformNotSupportedException on Windows and
  a CryptographicException on Linux - S-3's pattern again, one leg, two tests
  that skip on the other. Of a curve nobody knows it is a
  PlatformNotSupportedException on both (S-19): an assumption of one leg is
  to be run on the other before it is written down - the first take of S-19
  had both halves Windows-only, and the run in WSL said otherwise.
- **Windows PowerShell 5.1 started by a process of PowerShell 7 inherits
  7's PSModulePath**, and then loads 7's Microsoft.PowerShell.Security of
  the same name and fails: the peer takes PSModulePath away.
- **Posh-ACME tells poshac.me of every finalize** unless
  `Set-PAServer -DisableTelemetry`; win-acme connects to its default ACME
  server (ZeroSSL, as of 2.4.1) at every start, `--help` too, and writes
  into C:\ProgramData\win-acme. Both run with settings of the test's now:
  the server under test as the default, the configuration in the peer's
  directory - win-acme from a copy of its own, as it reads settings.json
  from beside wacs.exe alone.
- **On a Windows left as it was, "localhost" is the one name that
  resolves**, to both loopbacks: the Windows leg's certificates are of
  addresses and of "localhost".
- **win-acme asks for an address with a commonName of ""** (I-1), which
  Boulder reads as none and the PKI as an identifier: a cell red at an
  interop finding, which needs a fix on one side or the other.
- **The mutation sweep runs in a mirror** of the repository: a block takes
  hours, and the checkout stays usable - and no mutant is ever left in
  `libs/PKI` by a sweep cut short.
- **A survivor is read, not counted** ([MUTATION.md](MUTATION.md)): of the
  130 survivors of 362 mutants, 13 were gaps in what the suite claims to
  test. Swept again after the fixes, at `f5894b17`, the new code gave 3
  survivors of 30 new mutants, and 2 of them were gaps (a 405 without its
  `Allow`, `"reason": 0`), closed. Names the bench can prove by dns-01
  reached the five survivors of the commonName: one gap (a commonName of
  more than 64 characters), four choices no RFC makes; a server offering
  one challenge type alone, four more killed and one equivalent; a
  certificate signed outside ACME, the last gap; a clock the bench moves,
  five mutants of time, and the other ten of time read as equivalent or as
  boundaries no RFC sets; a restart and a disk that fails, five mutants
  of persistence; requests at once, three of the races, and finding S-21;
  HTTPS behind a redirect, the last of `validator`.
  Most of the rest change nothing, sit behind V-1, or lie outside
  the suite's reach: the operator's own API. What
  they have in common is only visible line by line.
- **The coverage matrix is a plan, the sweep is the check**: §4.2 listed
  "CN not among the SANs" for finalize and `notBefore`/`notAfter` for new
  orders, and no test had either. A test whose summary said "and the
  account object says so" never looked at the account object. Each was a
  survivor, and each is a test now.
- **The operator's API survives whole**: every one of its 33 mutants, the
  authorization checks among them, because the bench configures the PKI
  in-process. That is the PKI's own tests' to cover, not an ACME suite's -
  and they do since PKI `4ebb33e` (2026-12-11): the block `operator` of the
  sweep, judged by them, has 34 of its 37 mutants killed, the 3 left
  equivalent ([MUTATION.md](MUTATION.md)).

---

## 1. Guiding principles

1. **Never test Hermod with Hermod — and never the PKI with Hermod alone.**
   `PKITests/ACMETests` (Hermod's client against the PKI) and
   `HermodTests/ACME/TestACMEServer` (Hermod's client against a server of the
   same hand) agree with each other by construction. Here every assertion is
   checked against an independent reference: `RawACME`, a minimal hand-written
   JWS/JWK/ACME codec in `PKIConformance.Core` that uses neither
   `Hermod.ACME` nor `PKI.Enrollment`; vectors from RFC 7515/7638/8555/9773;
   and the behaviour of Pebble, Boulder, step-ca, certbot, lego and acme.sh.
   Certificates are judged by `openssl` in WSL as well as by .NET's `X509Chain`.
2. **Conformance failures are results, not test bugs.** A deviation from a MUST
   stays red, is tagged `KnownIssue`, and is recorded in `FINDINGS.md` with
   RFC section and verse until the fix lands upstream and the pin advances.
3. **Offline by default, graceful everywhere.** Everything in `conformance/`
   runs on loopback without WSL, Docker or network. Interop tests probe their
   prerequisites in `[OneTimeSetUp]` and `Assert.Ignore` with the exact command
   that would provide them. In CI an interop lane with skips is red.
4. **Every test names its law.** `[Property("RFC", "8555 §6.5")]` plus the
   requirement level (`[Property("Level", "MUST")]`); the fixture's doc comment
   quotes the sentence it encodes.
5. **Both directions, symmetric.** Every third-party client against the PKI,
   Hermod's client against every third-party server, and the diagonal
   Hermod ↔ PKI as a baseline. One matrix, generated from the test results.
6. **Far sides are pinned and named.** Every interop result records the exact
   version of the peer (banner, package version, or SHA-256 of the binary).
7. **A peer that lacks a feature is grey, not red.** certbot has no key
   rollover, acme.sh no profiles in older versions: such a cell is no
   failure of the PKI. It has no test at all - the peer's test class says in
   its remarks what its version lacks, and the matrix shows "—" - so that
   an interop lane stays one in which any skip is red (principle 3).

---

## 2. What is implemented (inventory from code review)

### 2.1 Hermod — ACME client

| Area | Present | RFC |
|---|---|---|
| Directory | fetched once and cached; `meta.externalAccountRequired` honoured | 8555 §7.1.1 |
| Nonces | pool of up to 16 from `Replay-Nonce`, `HEAD new-nonce` when empty, `badNonce` retried 3× | §6.5 |
| JWS | flattened JSON, `alg`/`nonce`/`url` + `jwk` (new-account) or `kid`, `application/jose+json` without charset, POST-as-GET with empty payload | §6.2, §6.3 |
| Account | newAccount (contact `mailto:`, ToS, EAB HS256), `onlyReturnExisting` | §7.3, §7.3.4 |
| Order | dns, wildcard, ip (RFC 8738); `profile` (draft-ietf-acme-profiles); `replaces` (RFC 9773) with fallback on `alreadyReplaced`/`conflict`/`malformed` | §7.4 |
| Challenges | http-01 from a Hermod HTTP server, dns-01 via Publish/Withdraw/IsVisible delegates; clean-up always | §8.3, §8.4 |
| Polling | `Retry-After` (delta and date), poll interval/timeout, `TimeProvider` | §7.5.1 |
| Finalize | own CSR: EC P-256/P-384, RSA 2048/4096; SAN = identifiers, CN = first DNS name ≤ 64 chars | §7.4 |
| Certificate | PEM chain with `Accept: application/pem-certificate-chain` | §7.4.2 |
| Revocation | by the account key, with reason | §7.6 |
| ARI | `renewalInfo` GET, certificate identifier, window, `Retry-After` | RFC 9773 |
| Manager | files laid out "as certbot would", renewal by ARI window or ⅓ lifetime, background loop | — |

What the code does not have yet is listed as ToDos in §2.4.

### 2.2 PKI — ACME server (in Hermod since phase M, §7.1)

| Area | Present | RFC |
|---|---|---|
| Resources | directory, new-nonce (HEAD 200 / GET 204), new-account, acct/{id}, acct/{id}/orders, key-change, new-order, order, authz, chall, finalize, cert, revoke-cert, renewal-info | 8555 §7.1 |
| Request checks | fresh nonce, `url` = target, `jwk` only for new-account, `kid` elsewhere, ES256/384/512, RS256, PS256, minimum RSA size, never `none`/MAC | §6.2–§6.5 |
| Answers | RFC 7807 problem documents with a fresh nonce on every answer, `Cache-Control: no-store`, `Link: rel="index"`, `rel="up"` on challenges | §6.7, §7.1 |
| Accounts | persisted in `acme/accounts.json`; contacts, deactivation, key change (`conflict` + `Location`), EAB with PKI-made keys, single use | §7.3 |
| Orders | ≤ 100 identifiers, dns/wildcard/ip, profiles, `allowedNames`, no `notBefore`/`notAfter`, authz reuse 30 days, in memory | §7.4 |
| Validation | http-01 on port 80 (configurable `http01Port` on a bench), redirects followed (≤ 10, HTTPS without certificate check), body ≤ 8 KiB, trailing whitespace ignored; dns-01 via the node's `DNSClient` (`LookupTXT` replaceable); wildcard by dns-01 only, ip by http-01 only | §8.3, §8.4, RFC 8738 |
| Issuance | names of the order exactly, CN = first name, only the CSR's key taken | §7.4 |
| Revocation | by the account, by an account that proved every name, by the certificate key; reasons 0, 1, 3, 4, 5 | §7.6 |
| ARI | renewal-info, `replaces`, `alreadyReplaced` | RFC 9773 |
| Admin | JSON API `v1/pki/acme` (settings, accounts, EAB keys), CLI `pkiACME` | — |

Orders do not survive a restart, by design; the restart behaviour is tested.
What the code does not have yet is listed as ToDos in §2.4.

### 2.3 Build dependencies

`libs/PKI/PKI/PKI.csproj` references `..\..\Norn`, `..\..\Urdr`,
`..\..\WWCP_Node`, and `WWCP_Node` references `..\..\WWCP_Core\WWCP_CoreData`.
The submodule set therefore matches `PKICLI`: Styx, Hermod, Norn, Urdr, PKI,
WWCP_Node, WWCP_Core (✅ §0.1). The PKI's frontend build (npm/webpack) is
switched off by `-p:SkipFrontendBuild=true` in `Directory.Build.rsp`: a global
property reaches every project alike, whereas `AdditionalProperties` on one
ProjectReference would build Hermod and the rest twice, once with and once
without it.

*2026-12-29: three more, as `PKICLI` has them, which the masters need and the
pins do not yet: MetrologicalCBOR.NET (Styx since 2026-12-16), COSE.NET
(`WWCP_CoreData`) and TOTP.NET (Hermod). Without them the nightly's lane
`against-submodule-masters` did not build from 2026-12-17 on. COSE.NET carries
a MetrologicalCBOR.NET of its own, so `MetrologicalCBORProject` in
`Directory.Build.rsp` points every project at the one in `libs/` - as `-p` for
the build and as `-restoreProperty` for the restore within it, which sees no
`-p` of that file.*

*2027-01-02: the pins need them too, Styx `bfea80b5` and Hermod `eec82aa9`.
Neither moves alone: Norn and `WWCP_CoreData` of before do not build against
a Styx without CBOR and COSE, so every submodule moved to its master.*

### 2.4 ToDos (§0.4)

Each has tracker tests tagged `ToDo` (excluded from CI like `KnownIssue`).

| ID | Where | ToDo | RFC |
|---|---|---|---|
| T-C1 | client | Update the account (contacts) - ✅ Hermod #447 | 8555 §7.3.2 |
| T-C2 | client | Deactivate the account - ✅ Hermod #447 | §7.3.6 |
| T-C3 | client | Key rollover (`keyChange`) - ✅ Hermod #447 | §7.3.5 |
| T-C4 | client | Deactivate an authorization - ✅ Hermod #449 | §7.5.2 |
| T-C5 | client | Revoke with the certificate's own key - ✅ Hermod #449 | §7.6 |
| T-C6 | client | Alternate chains (`Link: rel="alternate"`), choosing a preferred chain - ✅ Hermod #449 | §7.4.2 |
| T-C7 | client | Use `algorithms` of `badSignatureAlgorithm` - ✅ Hermod #453 | §6.2 |
| T-C8 | client | `userActionRequired` and changed terms of service, surfaced - ✅ Hermod #453 | §7.3.3 |
| T-C9 | client | `Retry-After` on `rateLimited`/503 outside polling - ✅ Hermod #453 | §6.6 |
| T-C10 | client | tls-alpn-01 responder - ✅ Hermod #456 | RFC 8737 |
| T-C11 | client | Connections to the ACME server resolved through Hermod's `DNSClient` - ✅ Hermod #459 | §0.3 |
| T-C12 | client | The account's orders list - ✅ Hermod #447 | §7.1.2.1 |
| T-S1 | server | tls-alpn-01 - ✅ PKI `e623b62` | RFC 8737 |
| T-S2 | server | CAA checking, `meta.caaIdentities` - ✅ PKI `5ab8dee` (RFC 8657's parameters not acted on, see §4.3) | RFC 8659, 8657; 8555 §7.1.1 |
| T-S3 | server | Alternate chains - ✅ PKI `8a0298b` | §7.4.2 |
| T-S4 | server | Rate limits with `Retry-After` - ✅ PKI `48efc2c` | §6.6 |
| T-S5 | server | http-01 resolved through Hermod's `DNSClient` - ✅ PKI `8a0298b` | §0.3 |
| T-S6 | server | http-01 redirect policy: http/https on ports 80/443 only, as Let's Encrypt (an interpretation, RFC 8555 does not settle it) - ✅ PKI `8a0298b` | §8.3, §10.2 |
| T-S7 | server | `subproblems` for errors of several identifiers - ✅ PKI `8a0298b` | §6.7.1 |
| T-S8 | server | Move into Hermod - ✅ Hermod #481, #484, #486, PKI `6933ca9` (Phase M, §7.1: the server suites run against the PKI and against Hermod with the bench's CA) | §0.2 |
| T-S9 | server | EdDSA (Ed25519) account keys - *"SHOULD implement"* - ✅ PKI `eb99742` (`EdDSATests`, the suite signing by BouncyCastle, §4.1) | §6.2, RFC 8037 |

---

## 3. Test taxonomy — four layers

### Layer 1 — Codec conformance (offline, pure)

`RawACME` checked against RFC vectors, then Hermod's and the PKI's codecs
checked against `RawACME` in both directions: a JWS that Hermod signs verifies
in `RawACME`, one that `RawACME` signs verifies in the PKI's `ACMEJWS`.

### Layer 2 — Behavioural conformance (offline, loopback)

- **2a — the PKI as a server**, driven by `RawACMEClient`, a hostile client
  that can get every field wrong on purpose.
- **2b — the PKI's validator**, against `ScriptedChallengeHost` (HTTP and DNS
  answers scripted per test: redirects, ports, sizes, CNAMEs, multiple TXT).
- **2c — Hermod as a client**, against `ScriptedACMEServer`, a server written
  from the RFC (not from `TestACMEServer`) with per-test fault injection.

### Layer 3 — Interoperability (WSL / Linux, Docker)

Real clients against an in-process PKI; Hermod against real servers. Peers are
native Linux binaries run through the `Wsl` bridge (WSL on Windows, directly on
Linux CI), Docker only where nothing else works (Boulder).

### Layer 4 — Live and external (optional)

Let's Encrypt staging (needs a public name and a DNS API), Boulder's full
compose stack, and a mutation sweep that grades the suite itself.

---

## 4. Coverage matrix

### 4.1 Codec (`PKIConformance.ACME.Codec.Tests`) ✅ 90

*Phase 1, 2026-11-26: 87 of 87 natively in WSL; on Windows 86 and one skip
(the example certificate of RFC 9773 is valid from 0001-01-01, which the
certificate store of Windows cannot hold; an equivalent certificate of its
key identifier and serial covers it there). No finding: Hermod's account key
and the PKI's `ACMEJWS` agree with the RFC examples and with `RawACME`
throughout.* What is not reachable at this layer moves on: Hermod's JWS
assembly, its external account binding and its CSR are private to
`ACMEClient` (phase 3, through `ScriptedACMEServer`); the PKI's ARI
identifier parsing and its key change are behind its HTTP resources
(phase 2). Noted on the way for phase 2: the PKI counts the bits of an RSA
modulus by whole octets and does not look at the public exponent (e = 1 or
an even e would be taken), and whether `ECDsa.Create` refuses a point off
the curve on Linux as it does on Windows is a question for both legs - it is
the other way round: Linux refuses it, Windows does not (S-3).

*2026-12-11: EdDSA of Ed25519 in the raw codec (RFC 8037), for the
trackers of T-S9: `RawEd25519Key`, PureEdDSA by BouncyCastle, which Hermod
and Styx bring along - .NET has no Ed25519 - and the JWK of the type "OKP"
in `RawJWK`. 3 tests against Appendix A: the public key of the private one
(A.2), the thumbprint of "crv", "kty" and "x" (A.3), the signature of the
example signed into exactly the one printed (A.4, deterministic) and
verified (A.5). 90 natively in WSL; on Windows 89 and the one skip.*

| RFC | Topic | Focus |
|---|---|---|
| 7515 App. A.3/A.4, 7518 | JWS ES256/ES384/ES512, RS256, PS256 | Signature encoding (raw r‖s, not DER), base64url without padding |
| 7638 §3.1 | JWK thumbprint | Example vector; member order and no whitespace; EC coordinates left-padded to the curve size |
| 8037 App. A | EdDSA (Ed25519) | The OKP JWK and its thumbprint; the example signed exactly and verified |
| 8555 §8.1 | Key authorization | `token "." thumbprint` |
| 8555 §8.4 | dns-01 digest | base64url(SHA-256(key authorization)) |
| 8555 §7.3.4 | EAB | HS256 over the outer `jwk`, `url` = new-account URL, MAC key with and without padding |
| 8555 §7.3.5 | Key change | Inner JWS: `jwk` of the new key, payload `{account, oldKey}`, same `url` |
| 9773 §4.1 | ARI certificate ID | AKI.serial, serial with leading zero octet, vectors from the RFC |
| 2986, 5280 | CSR | SAN set, CN length, key/signature algorithm, extensions; parsed with .NET's `CertificateRequest`, not Hermod |

### 4.2 Server (`PKIConformance.ACME.Server.Tests`) — `RawACMEClient` → PKI and Hermod's server ✅ 743

*Phase 2, 2026-11-26: 224 tests besides phase 0's 15 directory and nonce
tests; 29 red on Windows, 28 natively in WSL, all of them findings S-1 to
S-13 ([FINDINGS.md](FINDINGS.md)), tagged `KnownIssue`.* *2026-11-27: S-3's
test is two since - one gating where the platform checks the point, one
`KnownIssue` on Windows alone, each skipping on the other leg - as the
nightly, on Linux, reported the one test closable every night.* *Phase 7,
2026-11-28: 310 tests, natively in WSL 251 green, 57 red, 2 skipped - the
halves of S-3 and S-19 of Windows; on Windows, in the gate, 249 green and
the 2 halves of Linux skipped. New: the fuzzer (`Fuzzing/FuzzTests`, 28 cases - the
requests of every resource spoiled one change at a time, seeded, 200
requests a case) and the tests of what it found, S-14 to S-19 (round 4 of
[FINDINGS.md](FINDINGS.md)); and the tests of the gaps the mutation sweep
found ([MUTATION.md](MUTATION.md)): a mailto of no single address, the
agreement in the account object, an order's `notBefore`/`notAfter`, the
"error" of a new order, a CSR whose commonName is not of the order, the
keyIdentifier of an identifier of ARI.* Not covered yet:
persistence across a restart, the revocation as the CRL and OCSP show it
(by `openssl`), `Accept` variants of the download, EdDSA (T-S9).

*2026-12-05: S-1 to S-12 and S-14 to S-19 fixed (PKI `da70b13`, `d67bad6`,
`d092ebf`, pinned at `2904adf8`), and S-13 closed by design: a PKI of several
profiles and no default asks every order to name its profile, and its test
now tests that refusal. That test had had a PKI of one profile, which takes
the order and signs it as that one, but the order does not say so - S-20,
open, its test the one red one of 311. Natively in WSL 308 green, 1 red,
2 skipped; on Windows the halves of S-3 and S-19 green.*
*The same day, S-20 fixed (PKI `435f4e6`): the order names the profile
selected for it. 311 natively in WSL, 309 green, 2 skipped; on Windows the
same.*
*2026-12-05, the mutation sweep again at `f5894b17`: two gaps, two tests -
a 405 names POST in its `Allow` (9 cases), and `"reason": 0` is taken as no
reason. 321, all green.*
*2026-12-06: names the bench can prove - a name server of the bench is the
server's DNSClient, and dns-01 proves names and wildcards of `acme.test`.
`NameTests`, 5: a name, a wildcard, and no commonName beyond 64 characters
(RFC 5280), a gap of the sweep's pass 3. 326, all green.*
*The same day: a second configuration of the server under test -
`ChallengeTypeTests`, the server offering http-01 alone and dns-01 alone,
3 tests each: an authorization offers that type alone, it proves what it
can, and what it cannot is refused (RFC 8555 §8, §7.4). The sweep's pass 4
kills 4 more mutants of the challenge settings. 332, all green.*
*The same day: a certificate the CA signs outside ACME
(`IACMEServerUnderTest.SignOutsideACMEAsync`), and 3 tests of its
revocation over ACME - by an account that proved its names, by its key,
and of one of no names by no account (an interpretation of §7.6). The last
gap of the sweep, L1481, closed in pass 5. 335, all green.*
*The same day: a clock of the bench - `ACMEServerOptions.Clock`, a
`TimeProvider` the PKI goes by, which stands still unless a test moves it.
`ExpiryTests`, 5: an order pending or ready is invalid after its
"expires", not at it, and finalized no more; a valid authorization is
"expired" after it; the challenge of an expired authorization proves
nothing; a nonce of two days ago is badNonce (§7.1.3, §7.1.4, §7.1.6).
Pass 6 of `api` and pass 2 of `state` kill 5 more mutants of time. 340,
all green.*
*The same day: a restart of the server under test on what it kept, and a
disk that fails (`IACMEServerUnderTest.RestartAsync`, `WritesFail`).
`RestartTests`, 7: an account is known after a restart, and revokes its
certificate; an account answered 201, or an update answered 200, while
writes fail or the state file cannot be read, is kept; a refusal is a
problem document; a binding of an account not kept opens one later
(§7.3.1, §7.3.2, §7.3.4, §6.7, §7.6). Pass 3 of `state` kills 5 mutants
of persistence. 347, all green.*
*The same day: requests at once - 16 newAccount requests of a round,
signed before and let go together, each with an external account binding
whose JWK has white space in it, to widen a race's window.
`ConcurrencyTests`, 3: requests of one key at once open one account, and
those after the first are answered 200 with its URL (§7.3.1); a binding's
key opens as many accounts at once as one after the other (§7.3.4, an
interpretation). The second is red on the PKI: finding S-21, 401 rather
than 200, tagged `KnownIssue`. Pass 4 of `state` kills 3 of the 7 races.
350, 349 green.*
*The same day, S-21 closed by PKI `4cdc1d0`: where `TryAdd` finds the
key's account opened meanwhile, the server answers 200 with it. The pin
advanced, the test loses `KnownIssue`. 350, all green.*

*2026-12-07: the formats of the certificate a client asks for by `Accept`
(§7.4.2; RFC 9110, §12.5.1), 7 cases: an Accept of the default - by its
name, `*/*`, or preferred to another - is the PEM chain, the one without
Accept; one of `application/pkix-cert` or `application/pkcs7-mime` is the
end-entity certificate in that format, or the default as the default, or
406 (OPTIONAL); a single certificate links up to its issuer (SHOULD). The
PKI disregards Accept and sends its chain, as RFC 9110 allows. 357, all
green.*

*2026-12-07: trackers of T-S7 and T-S3, tagged `ToDo`.
`Of_Several_Identifiers_Refused_Each_Has_A_Subproblem` (§6.7.1, MAY): an
order of two names no certificate can have is refused with a subproblem of
each, which names it; and, not a tracker,
`No_Problem_Has_An_identifier_At_Its_Top_Level` (MUST NOT).
`An_Alternate_Chain_Starts_With_The_Same_Certificate` (§7.4.2, MAY): each
`Link: rel="alternate"` is a PEM chain of the same end-entity certificate,
and another than the default. 360: 358 of them green, the 2 red ones the
trackers.*

*2026-12-07: T-S7 and T-S3 done in the PKI, their trackers tests now. A new
order refused for several identifiers says each in a subproblem; the bench
starts the server of `FinalizeTests` with a second root, which cross-signs
its sub-CA (`ACMEServerOptions.AlternateChain`), and the PKI links that
chain as `alternate` (`cert/{id}/alternate/{n}`). And the tracker of T-S4,
`RateLimitTests`: a server started with three new orders an account an hour
refuses the fourth as `rateLimited` with a `Retry-After` (§6.6, MUST and
SHOULD); the control, another account's order, is taken. 362: 361 of them
green, the one red the tracker of T-S4.*

*2026-12-10: T-S4 done in PKI `48efc2c`, where its settings ask for it
(`"rateLimits": { "newOrdersPerAccount": { "count", "seconds" } }`; none by
default). An account's new orders are counted in a sliding window: beyond
the count, the problem `rateLimited`, status 429, with a `Retry-After` of the
seconds until the oldest counted leaves the window, one at least; each
account alone. The tracker is a test now: 362 of 362, 360 green and 2
skipped. No tracker of a ToDo is left.*

*2026-12-11: the revocation as a relying party sees it (§7.6; RFC 5280,
sections 4.2.1.13, 4.2.2.1 and 5.3.1; RFC 6960), the last of the cases not
covered. The bench starts the PKI with an address of its own
(`ACMEServerOptions.RevocationAddresses`), which what it signs names as its
CRL distribution point and OCSP responder. `RevocationStatusTests`, 3: a
certificate revoked as keyCompromise is in the CRL it names, fetched there
and read by `RawCRL`, for that reason, and was not before; one revoked
without a reason is in it as unspecified - no reasonCode, or 0 (SHOULD); and
on the WSL leg, one revoked by its own key as superseded is "revoked" by the
OCSP responder it names, for that reason, in a response openssl verifies to
the root - "good" before - and `openssl verify -crl_check` with the CRL it
names refuses it. 365: 363 green and 2 skipped.*

*2026-12-11: trackers of T-S9, tagged `ToDo` - account keys of Ed25519,
signed by the suite's `RawEd25519Key` (§4.1). `EdDSATests`, 4 (§6.2,
SHOULD): "EdDSA" is among the algorithms the server names; a key of
Ed25519 opens an account; its account places an order by its "kid"; and,
not a tracker, a signature of Ed25519 that does not hold opens no account
(MUST), green whether the server implements EdDSA or not. The PKI refuses
the algorithm as RFC 8555 has it for one it does not implement:
badSignatureAlgorithm, with its "algorithms" - so the three trackers are
red, and nothing else. `Every_Algorithm_It_Names_Opens_An_Account` tries
EdDSA too, once the server names it. 369: 364 green, the 3 red ones the
trackers, 2 skipped.*

*2026-12-11: T-S9 done in PKI `eb99742`: "EdDSA" among its algorithms, a
"jwk" of the type "OKP" and the curve "Ed25519" - Ed448 and X25519, an "x"
of other than 32 bytes or of no point of the curve badPublicKey - verified
as PureEdDSA by BouncyCastle (RFC 8037, section 3.1), its thumbprint of
"crv", "kty" and "x"; the key of a CSR of Ed25519 told from the
account's (§11.1), by the PKI's own tests. The trackers are tests now, and `Every_Algorithm_It_Names_Opens_An_Account`
opens an account of EdDSA too: 369, 367 green and 2 skipped. No tracker of
a ToDo is left but T-S8, the move into Hermod, which has none. The whole
run green against it: natively in WSL 1094 of 1096 and 2 skipped, interop B
129 of 129 - Boulder's 27 at the third run of them, as its vitess did not
start twice before, of the bench and not of the PKI; on Windows the gate, with interop A's 47 and the
diagonal's 60; the PKI's own tests 300 of 300, and again
once rebased onto `ee1c5d7` (npm packages of its frontend, the test SDK). The matrix stays at its run
against PKI `89c3df48`: no cell of it signs with EdDSA.*

*Since phase M (§7.1) every test here runs against both servers, but
`RevocationStatusTests`, which is the PKI's alone. With the tests that closed
the gaps of the sweep, and those of S-23: 743 of 743 on Debian 13, 742 in CI
and the one of OCSP in the nightly (pins of 2026-12-15).*

Grouped by RFC 8555 section; each line is a test cluster of 3–10 tests.

| § | Cluster | Examples |
|---|---|---|
| 6.2 | Request authentication | wrong Content-Type (incl. `; charset=utf-8`), compact and general serialization, two signatures, unprotected header, `alg: none`/`HS256`/`RS1`/`EdDSA` → `badSignatureAlgorithm` **with** `algorithms`, both or neither of `jwk`/`kid`, `jwk` with private members, curve ≠ alg, EC point not on the curve, RSA < 2048 → `badPublicKey`, tampered payload/header |
| 6.3 | POST-as-GET | GET on order/authz/cert → 405, payload `{}` where `""` is required and vice versa |
| 6.4 | URL integrity | `url` differs in scheme, host, port, path case, trailing slash, query |
| 6.5 | Replay protection | missing, reused, foreign, malformed nonce → `badNonce` with a new one; `Replay-Nonce` on **every** answer incl. 404/405/problems; HEAD 200 / GET 204 + `no-store`; 50 parallel requests |
| 6.7 | Errors | `application/problem+json`, `urn:ietf:params:acme:error:` prefix, status codes per type, `subproblems` for multi-identifier failures (§6.7.1) |
| 7.1 | Resources | directory fields absolute URLs, `meta` types, `Link: rel="index"` everywhere, account object incl. `orders`, order `expires`, authz `wildcard`, status values only from §7.1.6 |
| 7.1.6 | State machines | every legal transition driven, every illegal one refused: finalize while pending → `orderNotReady`, finalize twice, challenge after invalid authz, cert of an invalid order |
| 7.3 | Accounts | 201 + Location, existing key → 200 + same Location, `onlyReturnExisting` → `accountDoesNotExist`, ToS required, contacts (`invalidContact`, `unsupportedContact`, hfields, several), update, deactivate → everything after refused |
| 7.3.4 | EAB | wrong MAC, unknown or reused kid, `url` ≠ new-account, payload ≠ outer key, HS384/HS512, missing when required → `externalAccountRequired` |
| 7.3.5 | Key change | inner not signed by the new key, old key wrong, `url` mismatch, new key in use → 409 + Location, inner with and without nonce |
| 7.4 | New order | empty or unknown identifier types → `unsupportedIdentifier`; DNS names: trailing dot, upper case, `_`, U-label vs. A-label, label > 63, name > 253, `*.*.x`, `a.*.x`; IPs: leading zeros, IPv6 compressed vs. full, IP as `dns`; duplicates, 101 identifiers; `notBefore`/`notAfter` |
| 7.4 | Finalize | CSR names subset/superset/case-different, CN not among the SANs, bad CSR signature, CSR key = account key (§11.1), weak and unsupported keys (Ed25519?), padded base64url |
| 7.4.2 | Download | `Accept` variants, chain order leaf → root-1, `Link: rel="up"`, no alternates |
| 7.5.2 | Authz deactivation | deactivate, then a new order needs a new proof |
| 7.6 | Revocation | by the account, by another account with valid authz, by the certificate key (`jwk` = cert key), reasons 2/6/7/8/9/10 → `badRevocationReason`, twice → `alreadyRevoked`, then the revocation is visible in the PKI's CRL/OCSP (judged by `openssl`) |
| 10 | Security | token entropy ≥ 128 bit, nonce entropy, one account cannot read another's order/authz/cert (unauthorized) |
| RFC 8738 | IP identifiers | SAN iPAddress, no CN, dns-01 not offered for IPs, reverse names refused |
| RFC 9773 | ARI | unauthenticated GET, malformed and unknown IDs, `Retry-After`, window start < end, `replaces` of another account's or an unknown certificate, `alreadyReplaced` |
| profiles draft | Profiles | `meta.profiles`, unknown → `invalidProfile`, order echoes profile, certificate fits it |
| — | Persistence | accounts survive a restart, orders do not, and a client that re-orders afterwards succeeds |

### 4.3 Validation (`PKIConformance.ACME.Validation.Tests`) — PKI and Hermod's server → `ScriptedChallengeHost` ✅ 125

*Phase 2, 2026-11-26: 40 tests - http-01 green throughout (the request,
whitespace, wrong bodies and statuses, redirects and their loops, a host that
never answers, IPv6); dns-01 red throughout, every test of it at V-1; the
http-01 of a name through the server's `DNSClient` a tracker of T-S5; and
three self-tests of the bench's name server.*

*2026-12-05: V-1 fixed (PKI `e18938d`), dns-01 validates: 39 of 40 green,
the one red test the tracker of T-S5.*

*2026-12-07: the challenge host answers over TLS as well
(`ScriptedChallengeHost.ServeTLS`), with a certificate nobody trusts.
`A_Redirect_To_HTTPS_Is_Followed_Whatever_Its_Certificate`, 3 cases -
self-signed, expired, of another name: a redirect to HTTPS is followed and
its certificate not validated, as Let's Encrypt does (§8.3, an
interpretation). Pass 2 of `validator` kills L91, the last survivor the
sweep said needs a bench of its own. 42 of 43 green, the one red test the
tracker of T-S5.*

*2026-12-07: `A_Redirect_To_Another_Scheme_Is_No_Proof`, 3 cases - FTP, a
file, a data URL that carries the key authorization itself: no proof
(an interpretation). And the tracker of T-S6,
`A_Redirect_To_Another_Port_Is_Not_Followed`: the host serves the key
authorization on a second port (`ScriptedChallengeHost.ServeHTTP`), and a
redirect there is not followed. On a bench, port 80 is the server's port of
http-01; port 443 has no counterpart yet - once T-S6 is done, the server
needs the bench's port of HTTPS too, and the HTTPS test names its port by
it. 47: 45 of them green, the 2 red ones the trackers of T-S5 and T-S6.*

*2026-12-07: T-S5 and T-S6 done in the PKI, their trackers tests now: the
validator resolves the name of http-01 through its DNSClient, follows a
redirect itself - to HTTP on its port of http-01 and HTTPS on 443
(`http01HTTPSPort` on a bench, `ValidationFixture.HTTPSPort`), ten at most -
and refuses every other. The trackers of T-S1 (`TLSALPN01ValidationTests`,
RFC 8737: a certificate of the key authorization, on the host's port of
ALPN "acme-tls/1", is taken, one of another is no proof) and of T-S2
(`CAAValidationTests`, RFC 8659: `meta.caaIdentities`, an `issue` of another
CA at the name or its parent, a critical property unknown; the control, an
`issue` of this CA or none, green). The bench's name server answers CAA,
and the PKI's own on a bench knows the names of the bench. 55: 49 of them
green, the 6 red ones the trackers of T-S1 and T-S2.*

*2026-12-09: T-S1 done in PKI `e623b62`, where its settings ask for it
(`"challenges"`, `"tlsAlpn01Port"`; by default it offers http-01 and dns-01
alone, as tls-alpn-01 needs port 443 of the name). The bench asks for it;
the trackers are tests now, and four more: a name, an acmeIdentifier not
critical, a certificate of one name more, and no tls-alpn-01 for a
wildcard (RFC 8737, section 3, MUST NOT). The negatives see a handshake
of "acme-tls/1" at the host, so that it is the certificate that was
refused, not the connection. 59: 55 of them green, the 4 red ones the
trackers of T-S2.*

*2026-12-10: T-S2 done in PKI `5ab8dee`, where its settings name the CA's
identities (`"caaIdentities"`; without them the PKI of a charging network,
which signs for names of its own, looks at no CAA). The directory names
them (RFC 8555, section 7.1.1), and a ready order is refused at its
finalization - right before signing, as an authorization may be 30 days
old - with the problem "caa", and is invalid, where the Relevant RRset
(RFC 8659, section 3: the first, climbing from the name, the root not
asked) has an `issue` of other CAs only, `;`, a value that does not parse,
or a critical property other than `issue` and `issuewild`; for a wildcard
`issuewild` alone counts where there is one (section 4.3). A name server
that fails or does not answer is no permission: the problem "dns" - RFC
8659 has no rule for it. The parameters of RFC 8657, `accounturi` and
`validationmethods`, are not acted on: a CA that acts on them asks a
DNSSEC-validating resolver (RFC 8657, section 5.6), which the node's name
servers need not be, and one that does not is free to (section 5.2). The
trackers are tests now, and one more of two cases: an `issuewild` of
another CA forbids the wildcard, not the name itself. 61 of 61 green.*

*Since phase M (§7.1) against both servers, but the self-tests of the bench's
name server. With the tests that closed the gaps of the sweep: 125 of 125 on
Debian 13 (pins of 2026-12-15).*

http-01: 404/500, wrong body, trailing whitespace and CRLF (SHOULD ignore),
leading whitespace (must fail), body > 8 KiB, slow body, redirects (to HTTPS
with a bad certificate, to other ports, to other schemes, loops, > 10), Host
header, IPv6 literal, IP identifiers. dns-01: one of several TXT records,
split TXT strings, CNAME to a delegated zone, wildcard on the base name, case,
NXDOMAIN vs. empty answer, timeouts. The *policy* questions (redirect ports,
private addresses) go into the "Interpretations" section of `FINDINGS.md`,
because RFC 8555 does not settle them.

### 4.4 Client (`PKIConformance.ACME.Client.Tests`) — Hermod → `ScriptedACMEServer` ✅ 173

*Phase 3, 2026-11-26: 161 tests of Hermod's client and certificate manager,
and 5 of the bench itself (`BenchACMEServerTests`, by RawACME's client); 43
red, the same on both legs: 31 at the 14 findings of round 2, C-1 to C-11
and M-1 to M-3 ([FINDINGS.md](FINDINGS.md)), tagged `KnownIssue`, and 12
trackers, one for each client ToDo T-C1 to T-C12, tagged `ToDo`. On Windows
the test of the key file's mode skips (POSIX modes). Phase 5, 2026-11-27: the
manager's files against what certbot writes, by the reference of its real
run against Pebble (`fixtures/certbot/live-layout.json`) - 2 tests, one red at
M-4.* Not covered yet: an order of an unknown status, several challenges of
one type.

*2026-12-05: the 15 findings of Hermod fixed (Hermod `77a9c718`, pinned at
`bf14df70`): 156 of 168 green, the 12 red ones the trackers of T-C1 to
T-C12.*

*2026-12-07: the two not covered, interpretations both - an order of a
status RFC 8555 does not name, from the new order or from its
finalization, is an error at once that names it, and no certificate is
asked for (§7.1.3); of two http-01 challenges, each of a token of its own,
the client answers what it tells the server of with its own token, and
gets the certificate (§7.1.4). Both green for Hermod. 160 of 172 green, the
12 red ones the trackers of T-C1 to T-C12.*

*2026-12-07: T-C1, T-C2, T-C3 and T-C12 done in Hermod #447 (merged as
`2fca52a3`, pinned at `c0345810`): `UpdateAccountAsync`,
`DeactivateAccountAsync`, `ChangeKeyAsync`, `GetOrdersAsync`. Their four
trackers are green and lose `ToDo`; they call the API directly now, and
the list of orders has to name the order just obtained. 164 of 172 green,
the 8 red ones the trackers of T-C4 to T-C11.*

*2026-12-07: T-C4, T-C5 and T-C6 done in Hermod #449 (merged as
`9b09ef43`, pinned at `adc12fa5`, with the DNSClient fix #450):
`DeactivateAuthorizationAsync`, `RevokeCertificateByItsKeyAsync`, and
`PreferredChain` of `ObtainCertificateAsync` with
`ACMECertificate.AlternateChains`. Their trackers lose `ToDo` and call the
API directly; the one of T-C6 now chooses: the alternate asked for by the
issuer at its top, in another case, is taken, and the default kept as the
chain not taken. 167 of 172 green, the 5 red ones the trackers of T-C7 to
T-C11.*

*2026-12-07: T-C7, T-C8 and T-C9 done in Hermod #453 (merged and pinned
as `ec1cba2f`): account keys of ES256, ES384, ES512 and RS256, and of an
account yet to be opened a `badSignatureAlgorithm` taken up by a key of
the first of its `algorithms` (`OnAccountKeyChanged`);
`ACMEException.TermsOfService` and `ACMEProblem.Instance`; a 503 or
`rateLimited` of a Retry-After up to `MaxRetryAfterWait` waited out. Their
trackers lose `ToDo` and call the API directly; the one of T-C7 also has
the new key said, kept, and the account's. 170 of 172 green, the 2 red
ones the trackers of T-C10 and T-C11.*

*2026-12-09: T-C10 done in Hermod #456 (merged and pinned as `09ca95e7`):
`TLSALPN01ChallengeResponder`. Its tracker gives way to
`The_tls_alpn_01_Certificate_Is_Of_The_Key_Authorization`, 2 cases - a name
and an address: the suite asks the responder as RFC 8737, section 3, has
the server ask - ALPN "acme-tls/1", SNI of the name, or of the address's
reverse name (RFC 8738, section 6) - and finds "acme-tls/1" negotiated, a
self-signed certificate of a single subjectAltName of the identifier, and
a critical acmeIdentifier of the SHA-256 of the key authorization. The
client's whole order by it, against the PKI, is a test of the PKI's own
since T-S1 (`AnAddressIsProvenByTLSALPN01_WhereAskedFor`). 172 of 173
green, the one red the tracker of T-C11.*

*2026-12-09: T-C11 done in Hermod #459 (merged and pinned as `daabad8f`):
`ACMEClient` takes an `IDNSClient`, and without one makes its own
`DNSClient` of the machine's name servers - never the operating system's
resolver, never a system proxy; addresses and localhost ask no one. Its
tracker gives way to a test that hands the client the bench's name server,
which alone knows "ca.acme.test", and finds the directory reached and the
name asked there. The tracker looked for a parameter of the class
`DNSClient`; Hermod takes the interface, so it now takes any type a
`DNSClient` is. 173 of 173 green in WSL (on Windows 172, the key file's
owner-only test POSIX alone). Every client ToDo, T-C1 to T-C12, is done.*

| Cluster | Scenarios |
|---|---|
| Wire form | every request checked by `RawACME`: flattened JWS, header members, exact `url` incl. query, `""` for POST-as-GET, Content-Type, no nonce ever used twice, URLs taken from the directory, never constructed |
| Nonces | `badNonce` once → retried with the nonce of the error; always → gives up after 3; nonces from error answers kept; parallel orders share the pool safely |
| Locations | relative `Location`, absolute to another host, missing → clear error |
| Waiting | `Retry-After` delta/date on polls, authz stuck in `processing`, order `processing` after finalize, certificate URL late, timeout honoured (fake `TimeProvider`) |
| Problems | `rateLimited`/503 with `Retry-After`, `badSignatureAlgorithm` + `algorithms`, `userActionRequired` + `Link: rel="terms-of-service"`, `subproblems` carried into `ACMEException`, problem without `type`, HTML error from a proxy |
| Authorizations | already valid (reuse) skipped, `deactivated`/`expired`/`revoked`, several challenges of one type, a token with `../` or `%2F` (responder must not serve outside its prefix) |
| Certificates | alternate chains in `Link`, chains of length 1–4 (as Pebble randomizes), CRLF/extra whitespace in PEM, leaf only |
| Forward compatibility | unknown members, member order, unknown status, extra challenge types |
| CSR | SAN = identifiers exactly, CN rule, IPv6 canonical form, key type and signature as asked |
| ARI | no `renewalInfo`, 404, window in the past → renew now, `Retry-After`; `replaces` sent only where the directory has ARI |
| EAB | kid and MAC as given, padding tolerated |
| Manager | file layout and modes compared with what **certbot itself** writes (`live/`, `archive/`, `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem`) — the reference comes from a real certbot run against Pebble (§4.6) and is kept as a fixture |

### 4.5 Interop A (`PKIInterop.ACMEClients.Tests`) — real clients → PKI and Hermod's server ✅ 517

*Phase 4, 2026-11-27, natively in WSL: 122 tests - 111 of the matrix, the 6
account tests of lego of phase 0, 5 of the bench itself - 116 green, 6 red,
all of them dns-01 at V-1. No new finding: every client of the five takes
every cell of the PKI it has, and the refusals reach it in the RFC's words.
V-1 is seen three times over, by three DNS plugins of other hands: their
records arrive in BIND, and the PKI never asks.*

*Phase 6, 2026-11-27: 178 tests - certbot and acme.sh in both tiers,
Debian's and the pinned upstream's beside it - 168 green, 10 red, all of
them dns-01 at V-1 again, now by five versions of three plugins. The cells
only upstream has are green: certbot 5.10.0 orders addresses of both
families and renews of its own when the PKI's window of ARI is due; acme.sh
3.1.7 asks for a profile, says what a renewal replaces, and renews when the
window is due. No new finding. What the run gave cell by cell, generated:
[docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md). There a cell is a test of its own: the
account every other test opens on its way is "–" for all but lego, whose
account tests are the only ones of that cell.*

*2026-12-13, after Phase M: against Hermod's server as well
(`ServersUnderTest.OfInterop`, Hermod `3f6a9176`, signing with the bench's
CA) - every fixture of the ten clients twice, 517 tests with the bench's 5,
the 256 of each server green at the first run, on both legs. Hermod's table
of the matrix is the PKI's cell for cell. "Revocation by the account, in the
CRL" there asks the server alone: Hermod's server has no CRL, as
`RevocationStatusTests` do not run against it (§7.1). No new finding.*

The server - the PKI or Hermod's - runs in-process, one per test, its `http01Port` the port of the
client's own web server or of the bench's web server of a webroot, its
`DNSClient` pointed at a BIND of the test. The clients run as native Linux
programs, natively in WSL (`build/test-in-wsl.sh`) or on Debian (the
nightly), in a namespace of `build/bench-namespace.sh` where the names of
the bench resolve to the loopback. dns-01 goes through **BIND 9 with TSIG
and RFC 2136 updates**, so that each client's *own* DNS plugin is exercised
(`certbot-dns-rfc2136`, lego's `rfc2136`, acme.sh's `dns_nsupdate`).
dehydrated and uacme have no DNS plugin but hooks, and theirs write into the
same BIND by nsupdate: uacme's own, Debian's `nsupdate.sh`, configured at
its top as its comments say and given a dig that asks the BIND of the test
for every name server of the zone (the hook asks `@ns.acme.test.`, which no
resolver of the bench knows); dehydrated's a few lines of the suite's, as
the example hook it ships proposes. The second, simpler path through
`pebble-challtestsrv` is not built: it would prove nothing BIND does not,
until V-1 is fixed.

✅ green · ❌ red, at a finding · — the client's version lacks it (no test,
principle 7) · ⬜ not built yet

| Feature | certbot 4.0.0 | **certbot 5.10.0** | **lego 5.8.1** | acme.sh 3.1.1 | **acme.sh 3.1.7** | dehydrated 0.7.2 | uacme 1.7.6 |
|---|---|---|---|---|---|---|---|
| Account: new + ToS + contact | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Account: EAB | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Account: new contact / deactivate | ✅ / ✅ | ✅ / ✅ | — / — | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| Account: key rollover (§7.3.5) | — | — | ✅ | — | — | — | ✅ |
| Account key types | ✅ RSA 2048/3072/4096 (RSA alone) | ✅ RSA 2048/3072/4096 (RSA alone) | ✅ EC256/384, RSA2048-4096; ML-DSA refused | ✅ ec-256/384, 2048 | ✅ ec-256/384, 2048 | ✅ P-256/384/521, RSA 2048/4096 | ✅ EC, RSA |
| http-01 own web server / webroot | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | — / ✅ | — / ✅ |
| dns-01 RFC 2136: record written / certificate | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ (a hook of nsupdate) | ✅ / ✅ (`nsupdate.sh`) |
| Wildcard / 16 SANs | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| IP identifiers v4 / v6 (RFC 8738) | — | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | — (sends an address as "dns": refused ✅) | ✅ / ✅ |
| Own CSR | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Certificate keys ec256/ec384/rsa2048/3072/4096 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ (no 3072) | ✅ |
| Profiles (preferred / required) | ✅ / ✅ | ✅ / ✅ | ✅ | — | ✅ | — | — |
| Renewal forced / `replaces` (RFC 9773) | ✅ / — | ✅ / — | ✅ / ✅ | ✅ / — | ✅ / ✅ | ✅ / — | ✅, window read / — |
| Renewal of its own when the window of ARI is due (RFC 9773, §4.2) | — | ✅ | ✅ | — | ✅ | — | ✅ |
| Revoke by account, reason, in the CRL / by certificate key | ✅ / ✅ | ✅ / ✅ | ✅ / — | ✅ / — | ✅ / — | ✅ / — (asks the key's account first: `accountDoesNotExist` ✅) | ✅ / ✅ |
| tls-alpn-01 only → clean "no challenge for it" | — | — | ✅ | ✅ | ✅ | ✅ | ✅ (`ualpn.sh`) |
| tls-alpn-01, the PKI told to offer it (T-S1): a name / an address | — | — | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | — (no TLS server of its own) | ✅ / ✅ (`ualpn`) |
| Refused: `rejectedIdentifier` / `externalAccountRequired` / wrong answer | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ / ✅ (read from the directory) / ✅ | ✅ / ✅ / ✅ |

**lego is a first-class peer**: it implements the most of the extensions the
PKI has (IP identifiers, ARI, profiles, EAB, RFC 2136, key rollover) and
tls-alpn-01, which the PKI offers where it is told to (T-S1) — so it covers
the most cells, positive and negative. uacme is the second: key rollover, revocation by the
certificate's key, ARI's window.

*Phase 7, 2026-11-28: three more columns, beside the seven above - Python's
acme, for what no client of the command line does, and the two clients of
Windows, natively on Windows. 230 tests: 183 natively in WSL - the 178 of
phase 6 and 5 of Python's acme - 173 green, 10 red at V-1 as before; 47
natively on Windows, 45 green, 2 red at I-1. Python's acme 5.10.0 (certbot's library, from
certbot's venv) is driven by a script of the suite's (`PythonACME.py`) that
reports every answer of the server step by step: the PKI changes an
account's key, gives up an authorization and then marks its order invalid,
refuses a CSR of other names as badCSR and keeps the order ready, and
revokes alice's certificate for bob, who proved its names, and not for
mallory. Posh-ACME 4.35.0 (Windows PowerShell 5.1) and win-acme 2.4.1 run
against the PKI in the test process on the loopback, with no WSL and no
firewall between them, judged by the host's own openssl; their names are
addresses and "localhost", the one name a Windows left as it was resolves.
Every cell of Posh-ACME is green; win-acme's are but its certificates of
addresses, red at I-1. The three new rows are of these clients alone.*

*Phase 4's rest, 2026-11-28: dns-01 by the hooks of dehydrated and uacme, 6
tests more natively in WSL, 189 - 175 green, 14 red at V-1. Both hooks
write their record into BIND, TSIG-signed, and take it away after; uacme's
sees it answered first. The certificates and the wildcards are red at V-1,
as for the three plugins: V-1 seen now by five clients in seven versions.
No new finding.*

*Phase 4 done, 2026-12-04: the last ⬜ cells, 17 tests more natively in
WSL, 206 - 192 green, the 14 red ones at V-1 as before. Account keys:
certbot's is RSA in both versions, of the size of `--rsa-key-size`, 2048
to 4096; dehydrated's of `ACCOUNT_KEY_ALGO`, P-256, P-384, P-521 (ES512)
and RSA. lego and uacme renew of their own when the PKI's window of ARI is
due - the certificate revoked out of band by its own key, as in an
incident. dehydrated and uacme (Debian's `ualpn.sh` as its hook) are told
cleanly that there is no tls-alpn-01. dehydrated reads
`externalAccountRequired` from the directory and asks for no account. Its
`--privkey` for revocation by the certificate's key does not get that far:
0.7.2 first asks for the account of the key, and the PKI answers
`accountDoesNotExist`, as section 7.3.1 says - a gap of the client, and
the PKI's answer a cell of its own. No new finding. The matrix: 346 ✅ ·
19 ❌ of 365 interop tests.*

*2026-12-05: V-1 fixed (PKI `e18938d`): the 14 tests of a certificate by
dns-01 are green - a name and a wildcard by each of the seven, the records
written by RFC 2136 and by the hooks. uacme keeps a wildcard's certificate
under its base name (`acme.test/`), where the suite now looks. 206 natively
in WSL, all green. uacme writes the scalar of an EC key as the content of an
INTEGER - 33 octets, a zero ahead, for every other key - where RFC 5915
wants 32; the suite's revocation by the certificate's key takes it either
way.* *The same day, I-1 fixed (PKI `2904adf`): the PKI takes a commonName
of "" as none, and win-acme gets its certificates of addresses - 47 natively
on Windows, all green.*

✅ green · ❌ red, at a finding · — the client lacks it · ⬜ not built yet · ◻ not on
this leg (no names on Windows but "localhost"; no port 80 without an administrator)

| Feature | acme 5.10.0 (Python) | **Posh-ACME 4.35.0** | **win-acme 2.4.1** |
|---|---|---|---|
| Account: new + ToS + contact / EAB | – (certbot's) | ✅ / ✅ | ✅ / ✅ |
| Account: new contact / deactivate | – (certbot's) | ✅ / ✅ | — / — (its menu alone) |
| Account: key rollover (§7.3.5) | ✅ | ✅ | — |
| Account key types | – (certbot's) | ✅ ec-256/384, 2048, 4096 | — (ES256 alone) |
| **Authorization: deactivated (§7.5.2)** | ✅ order invalid, nothing issued | ✅ | — |
| http-01 own web server / webroot | ✅ (acme.standalone) / – | ◻ / ✅ localhost | ◻ / ✅ localhost |
| IP identifiers v4 / v6 (RFC 8738) | – | ✅ / ✅ | ✅ / ✅ (❌ I-1 until 2026-12-05) |
| Own CSR | – | ✅ | ✅ |
| Certificate keys ec256/ec384/rsa2048/3072/4096 | – | ✅ | ✅ |
| Profiles | – | ✅ | ✅ |
| Renewal forced / `replaces` (RFC 9773) | – | ✅ / ✅ | ✅ / ✅ |
| Renewal of its own when the window of ARI is due | – | ✅ | ✅ |
| Revoke by account, reason, in the CRL / by certificate key | – | ✅ / ✅ | ✅ (no reason) / — |
| **Revocation by an account that proved the names (§7.6)** | ✅ (and refused for one that did not) | – | – |
| Refused: `rejectedIdentifier` / `externalAccountRequired` / wrong answer | – | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ |
| **Refused: a CSR of other names (`badCSR`, §7.4)** | ✅ | – | – |

Every cell asserts, independently of the PKI's own view: the names of the
leaf by .NET, exactly the ones asked for; the chain verified to the PKI's
root by `openssl verify -purpose sslserver`; key type and size as asked;
EKU serverAuth; AKI present; the certificate kept by the PKI as issued (its
state in-process, `ServerIssued`); a revoked certificate held revoked, for
its reason, and listed by the PKI's CRL (`openssl verify -crl_check`). What
the client said - its output, certbot's `letsencrypt.log`, acme.sh's log,
BIND's log - is the evidence of a red cell.

*2026-12-10: tls-alpn-01 by the clients themselves, the PKI told to offer
it alone (T-S1, `"challenges": ["tls-alpn-01"]`) and to ask at the port
the client's TLS server listens at: lego (`--tls --tls.address`), acme.sh
in both versions (`--alpn --tlsport`) and uacme with `ualpn`, its own TLS
proxy, started as a user with a control socket of the test's and told the
key authorization by a copy of Debian's `ualpn.sh` that asks that socket.
A name and an address, by its reverse name (RFC 8738, section 6): 8 tests
more, all green. certbot has no tls-alpn-01, dehydrated no TLS server of
its own. The tests of "tls-alpn-01 alone: no challenge for it" stay, against
the PKI as it is by default.*

### 4.6 Interop B (`PKIInterop.ACMEServers.Tests`) — Hermod → real servers ✅ 129

*Phase 5, 2026-11-27, natively in WSL: 108 tests - 97 of the
matrix, 4 of the reference run of certbot, 7 of the bench itself - 105
green, 3 red: C-7 against Pebble 2.10.3 and against Boulder, and M-4, the
one new finding. Hermod's client takes every cell of the four servers it
has. What a run gives cell by cell, generated:
[docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md).*

Every test starts its server - Boulder once for the fixture, it takes
minutes - with a name server of its own that answers every name with the
loopback (pebble-challtestsrv; Boulder's own inside its stack), validating
http-01 at the port of **Hermod's own `HTTP01ChallengeResponder`** (Pebble's
`httpPort`, step-ca's `--acme-http-port`, Boulder through a forwarder of port
80) and dns-01 by the records **Hermod's own `DNS01ChallengeResponder`** writes
through the delegates into challtestsrv's `/set-txt`. Every exchange is kept
by the client's HTTP handler (`RecordingHandler`) and judged by RawACME
(`WireForm`): flattened JWS, "url" exactly, nonces handed out and used once,
the retry after badNonce with the nonce of its answer, POST-as-GET.

✅ green · ❌ red, at a finding · — the server lacks it (no test, principle
7) · ⬜ not built yet

| Feature | Pebble 2.6.0 (Debian) | Pebble 2.10.3 | step-ca 0.30.2 | **Boulder** v0.20261117.0 (Docker) |
|---|---|---|---|---|
| Account: new + ToS + contact / found by its key / none for a new key | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ✅ (no ToS) / ✅ / ✅ | ✅ / ✅ / ✅ |
| EAB: bound / without one Hermod says so and sends nothing / a wrong MAC refused | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | — / ✅ (`requireEAB`) / — (keys only Certificate Manager makes) | — |
| http-01 by Hermod's responder: a name / 16 names | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| dns-01 by Hermod's responder, record taken away after | ✅ | ✅ | ✅ | ✅ |
| tls-alpn-01 by Hermod's responder: a name / an address (RFC 8738, §6) | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ in "shortlived" (port 443 of the forwarder) |
| tls-alpn-01 on the port of Hermod's own HTTPS server (Hermod #472) / WebSocket server (#474) | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| Wildcard by dns-01 and its base by http-01 | ✅ | ✅ | ✅ | ✅ |
| IP identifiers v4 / v6 (RFC 8738) | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ in "shortlived" (v6 on a net the suite adds) |
| Certificate keys P-256, P-384, RSA 2048, 4096 | ✅ | ✅ | ✅ | ✅ |
| `badNonce` storm of 50 % / 90 % (`PEBBLE_WFE_NONCEREJECT`) | ✅ / ✅ | ✅ / ✅ | — | — |
| Chains of 1, 2, 4 intermediates / alternate roots: the default chain kept (choosing one: T-C6) | ✅ / ✅ | ✅ / ✅ | — | — |
| A valid authorization reused, not proven again (`PEBBLE_AUTHZREUSE`) | ✅ | ✅ | — (a new one every order) | ✅ |
| Profiles: issued / unknown refused / an unadvertised one not asked for | — | ✅ / ✅ / ✅ | — | ✅ / ✅ / ✅ |
| ARI: the window in the lifetime / "replaces" sent and taken | ✅ (draft 03) / ✅ | ✅ / ✅ | — | ✅ / ✅ |
| Revocation: with a reason, as the server keeps it / again: `alreadyRevoked` | ✅ / ✅ | ✅ / ✅ | ✅ in its CRL, by openssl / ✅ | ✅ in its `certificateStatus` / ✅ |
| Manager: files / renewal when the server's window is due / by a third of the lifetime, without ARI | ✅ / ✅ / — | ✅ / ✅ / — | ✅ / — / ✅ | ✅ / ✅ / — |
| Every exchange as RFC 8555 has it, by RawACME | ✅ | ✅ | ✅ | ✅ |

**The reference run** (`CertbotReferenceTests`, certbot 4.0.0 against
Pebble 2.10.3): the manager's fullchain.pem and privkey.pem are named,
moded (0644, 0600), encoded (PEM blocks, PKCS#8, LF) and of the kind of key
of certbot's own ✅; they end with a newline as certbot's do ✅ (❌ M-4 until
2026-12-05); Hermod's `ServerCertificateFile` reads certbot's live/ through its
symbolic links ✅; and a manager pointed at certbot's live/ takes the
certificate over and orders nothing ✅. What certbot wrote is
`fixtures/certbot/live-layout.json`, the reference of the offline test of
§4.4.

Pebble is the gate (it exists to catch client assumptions); step-ca is a
second, unrelated server stack; Boulder is Let's Encrypt's production code and
the strongest evidence that Hermod works against Let's Encrypt - in the
nightly's Docker lane, because its compose stack is heavy.

*Phase 5's rest, 2026-12-04, natively in WSL - Boulder too, whose stack now
comes up there: 5 tests more, 113, all 5 green. Boulder reuses a valid
authorization, and Hermod proves nothing again (counted as the POSTs of
"{}", whatever a server names its challenges); it keeps a revocation as
Hermod asked, revoked for superseded, in its `certificateStatus` (read from
its MariaDB); and it issues for an IPv6 address in "shortlived" - the
forwarder's, on a /64 of Let's Encrypt's own 2602:80a:6000::/48 that the
suite adds to Boulder's "public" network by an override of its compose
file, the forwarder now listening on both families. step-ca answers a
second revocation `alreadyRevoked`, and with "requireEAB" its directory says
externalAccountRequired: Hermod says so and sends nothing. Two cells of
step-ca are grey: it reuses no authorization - a second order comes with a
new one, pending - and the open-source step-ca makes no keys of a binding:
its admin API answers that this is "only available in Certificate
Manager", so a bound account and a wrong MAC have no test. No new
finding.*

*2026-12-05: C-7 and M-4 fixed (Hermod `77a9c718`, pinned at `bf14df70`):
Hermod asks Pebble 2.10.3 and Boulder for no profile they do not advertise,
and its manager's files end with a newline as certbot's do. 113, all green -
the two tests of what a server says to an unknown profile now build their
client with `AllowUnadvertisedProfiles`, since Hermod refuses to ask for one
by default.*

*2026-12-10, at Hermod `69c1c849` (#472): tls-alpn-01 by Hermod's
`TLSALPN01ChallengeResponder` against all four - Pebble's `tlsPort`,
step-ca's `--acme-tls-port` with tls-alpn-01 the provisioner's one
challenge, Boulder at port 443 of the forwarder, which now hands 443 on as
it does 80. A name, an address (Boulder's in "shortlived", the forwarder's,
as for http-01), and a name answered on the port of one of Hermod's own
HTTPS servers, whose `TLSALPN01Responder` takes the handshakes of
"acme-tls/1" and leaves every other to the server's certificate. 12 tests
more, 125, all green at the first run.*

*2026-12-11, at Hermod `3b0bf437` (#474): the same on the port of one of
Hermod's own WebSocket servers, whose `TLSALPN01Responder` is its
listener's. 4 tests more, 129, all green at the first run.*

*Phase 7, 2026-11-28: **Let's Encrypt's staging** itself, over the internet
(`PKIInterop.PublicCAs.Tests`, category Online, opt-in, no CI): 4 tests, 4
green, every exchange judged by RawACME as above. Hermod reads the
directory - newNonce, newAccount, newOrder, revokeCert, renewalInfo, the
terms - opens an account with the terms agreed, finds it again by its key
(onlyReturnExisting, and a second newAccount answered 200 with the same
URL), and finds none for a new key. A run opens two accounts of keys made
for it, with no contact. Orders are not built: they need a public name with
a DNS API (§10), and a key change and a deactivated account need Hermod's
client to have them first (T-C3, T-C2).*

### 4.7 Baseline diagonal (`PKIInterop.Diagonal.Tests`) — Hermod ↔ PKI ✅ 60

The existing scenarios of `PKITests/ACMETests` rerun here behind a recording
proxy whose captures `RawACME` judges request by request. Neither side can then
hide a shared misreading of the RFC behind the other.

*Done 2026-12-05, at PKI `f5894b17` and Hermod `dd93b58b`: 55 tests, all
green on Windows and natively in WSL; no finding.* Hermod's `ACMEClient` and
`ACMECertificateManager` against the PKI's server (`PKIACMEServer`), both in
the test process on the loopback - no WSL, no Docker, no openssl, so the
diagonal runs on every leg and in the default run. Every exchange goes
through `RecordingHandler` (the "proxy": TLS needs no terminating, §6) and is
judged from both ends: what Hermod sent by `WireForm.Judge`, as against
Pebble, step-ca and Boulder; what the PKI answered by the new
`WireForm.JudgeAnswers` - a Replay-Nonce on every answer to a POST, base64url,
never twice, newNonce `no-store`; no 5xx; errors as problem documents of
ACME's namespace; newAccount and newOrder with their Location; orders,
authorizations and challenges with their members, the identifier of a
wildcard without its "*." and the base with `"wildcard": true`, tokens of 128
bits; certificates as `application/pem-certificate-chain`. A certificate is
judged by .NET's chain to the PKI's root, a revocation by the suite's own
reading of the PKI's CRL (`RawCRL`: entries, reasons, the signature by the
sub-CA's key). The PKI is a column of matrix B, "PKI f5894b17":

| Cell (matrix B) | PKI |
|---|---|
| Directory read, as RawACME reads it / account new + ToS + contact / found by its key / none for a new key | ✅ / ✅ / ✅ / ✅ |
| EAB: bound / without one Hermod says so and sends nothing / a wrong MAC `unauthorized` / **a key opens one account, of eight at once** | ✅ / ✅ / ✅ / ✅ |
| http-01: a name / 16 names | ✅ / ✅ |
| tls-alpn-01 alone, the PKI told to offer it (T-S1): a name / an address / on the port of Hermod's HTTPS server / WebSocket server | ✅ / ✅ / ✅ / ✅ |
| dns-01, the record taken away after / wildcard **and its base by dns-01** | ✅ / ✅ |
| IP identifiers v4 / v6; certificate keys P-256, P-384, RSA 2048, 4096 | ✅ / ✅; ✅ 4 |
| A valid authorization reused; **refused: rejectedIdentifier; a challenge not answered: the order invalid** | ✅; ✅; ✅ |
| Profiles: issued / unknown `invalidProfile` / an unadvertised one not asked for / **the one there is, without a default** (S-20) | ✅ / ✅ / ✅ / ✅ |
| ARI: the window in the lifetime / "replaces" sent and taken / **a certificate replaced once** (`alreadyReplaced`) | ✅ / ✅ / ✅ |
| Revocation with a reason, in the CRL / again `alreadyRevoked` / **by an account that proved nothing, `unauthorized`** | ✅ / ✅ / ✅ |
| Manager: files / renewal when the server's window is due / by a third, without ARI | ✅ / ✅ / — (the PKI always has a window) |
| badNonce storms, chains of other lengths, alternate roots | — (the PKI has no knob for them) |

The rows in bold are new, from the PKI's ACMETests; no other server has been
asked them yet. The bench of the diagonal (`BenchDiagonalTests`, 23 tests):
`JudgeAnswers` finds nothing in a recording written by hand as RFC 8555 has
it, and each of 20 spoiled answers where it is; `RawCRL` reads CRLs of .NET's
`CertificateRevocationListBuilder`, of EC and RSA, and refuses a signature
spoiled or of another key.

*2026-12-10, at Hermod `69c1c849`: 4 tests more, 59 - sixteen names by
http-01 (the PKI resolves them through its DNSClient since T-S5), and
tls-alpn-01, the PKI told to offer it alone: a name, an address, and a name
on the port of Hermod's own HTTPS server (Hermod #472). They found a gap of
T-S1 in the PKI: with tls-alpn-01 offered alone, newOrder refused a name
("cannot be proven here") and an address (only http-01 named as its
proof) - the PKI's own tests had offered it beside http-01. Fixed in PKI
`89c3df4` the same day; its test now offers tls-alpn-01 alone.* *2026-12-11, at
Hermod `3b0bf437` (#474): the same on the port of one of Hermod's own
WebSocket servers - 60.*

What the PKI's ACMETests test of the PKI alone stays there: the settings and
the administrator's API, requests no client sends (a nonce never handed out,
a JWS for another URL, a CSR on a curve nobody knows), and the eight racers'
account read from the PKI's state - here their one account is what the PKI
answered Hermod.

*Learned: dns-01 of "localhost" cannot be proven - Hermod's DNSClient, as
every resolver, answers a name below "localhost" itself and asks no server
(RFC 6761, section 6.3); so dns-01 uses the suite's zone, `acme.test`, and
the wildcard's base is proven by dns-01 too, as the PKI's http-01 resolved
through the system before T-S5. And where an authorization turns
invalid, Hermod gives up without reading the order again: the test reads it,
`invalid` as section 7.1.6 has it.*

---

## 5. Solution layout

```
PKIConformanceTests.slnx
README.md  PLAN.md  FINDINGS.md  [MUTATION.md]  LICENSE  SECURITY.md  redo.sh
.gitattributes  .gitignore
build/
  CommonTestSettings.props          net11.0, NUnit 5, analyzers (as DNS/SMTP/NTS)
  test-in-wsl.sh                    the suite natively in WSL, from a copy in the Linux file system
  bench-namespace.sh                a run where the bench's names resolve to the loopback (no root)
  peers/                            setup-wsl.sh (--check, --with-boulder, --only-boulder), pins.env (versions + SHA-256),
                                    certbot-requirements.txt (certbot's venv, every package by its hashes),
                                    setup-windows.ps1 (-Check): Posh-ACME and win-acme for the Windows leg
  closable.sh                       which KnownIssue and ToDo tests pass: the nightly's summary
  mutation/                         genmut.py (the mutants), sweep.py (a block, in a mirror), results/ (a verdict a mutant)
src/
  PKIConformance.Core/
    RawACME/                        JWS, JWK, thumbprint, EAB, key change, CSR reader, ARI id
    Scripted/                       RawACMEClient, ScriptedChallengeHost, ScriptedDNSServer, ScriptedACMEServer,
                                    BenchCA (issues with .NET alone), BenchClock (a TimeProvider that writes every wait down)
    Servers/                        IACMEServerUnderTest, PKIACMEServer (in-process PKI), BenchTLS
    Peers/                          Peer, Lego, Certbot, AcmeSh, Dehydrated, Uacme, Bind (BIND 9 with RFC 2136);
                                    PythonACME (+ PythonACME.py, the driver of Python's acme); PoshACME, WinAcme (Windows);
                                    Pebble, StepCA, Boulder, ChallTestSrv (IACMEServerPeer, IChallengeDNS),
                                    RecordingHandler, WireForm (the recorded exchanges judged by RawACME: requests, and answers)
    Wsl.cs  Native.cs  TestEnvironment.cs  TestCategories.cs  OpenSSL.cs  RawCRL.cs  BenchNames.cs  Pins.cs  Fixtures.cs
    InteropCells.cs  InteropMatrix.cs  the cells of the matrices; a test's [Cell], written into its output
conformance/
  PKIConformance.ACME.Codec.Tests/
  PKIConformance.ACME.Server.Tests/   Fuzzing/: JSONMutator, FuzzTests - every resource's requests spoiled, seeded
  PKIConformance.ACME.Validation.Tests/
  PKIConformance.ACME.Client.Tests/
interop/
  PKIInterop.ACMEClients.Tests/     certbot and acme.sh (Debian's and upstream's), lego, dehydrated, uacme, Python's acme → PKI and Hermod's server;
                                    Posh-ACME, win-acme → both, natively on Windows (WindowsInteropFixture)
  PKIInterop.ACMEServers.Tests/     Hermod → Pebble, step-ca, Boulder
  PKIInterop.Diagonal.Tests/        Hermod ↔ the PKI, in-process on the loopback (§4.7); BenchDiagonalTests: the judge of answers, RawCRL
  PKIInterop.PublicCAs.Tests/       Let's Encrypt staging (Online, opt-in)
InteropReport/                      .trx → docs/INTEROP-MATRIX.md, by the cells the tests wrote (InteropCells.cs linked)
docs/INTEROP-MATRIX.md              the matrices of the last run, generated
fixtures/                           certbot/live-layout.json: what certbot writes into live/
libs/  Styx  Hermod  Norn  Urdr  PKI  WWCP_Node  WWCP_Core  MetrologicalCBOR.NET  COSE.NET  TOTP.NET
```

No root `Directory.Build.props` (it would leak into the submodules), only
`src/`, `conformance/` and `interop/` props importing
`build/CommonTestSettings.props`. Only `PKIConformance.Core` references the
submodules. The prefix `PKIConformance.ACME.*` leaves room for the PKI's other
enrolment protocols (EST, RFC 7030) later, without renaming anything.

---

## 6. Infrastructure design

- **`PKIACMEFixture`** — a started PKI on fresh ports (`WWCP_Node_TestKit`'s
  `TestPorts`), a root and a sub-CA, ACME settings set per test through
  `PUT v1/pki/acme` (open / `allowedNames` / EAB required / profiles /
  `http01Port`), EAB keys made through `POST v1/pki/acme/eab`, and optionally
  HTTPS with a TLS certificate the PKI issues to itself; the root goes to the
  clients as `REQUESTS_CA_BUNDLE` (certbot), `LEGO_CA_CERTIFICATES` (lego),
  `--ca-bundle` (acme.sh).
- **Name resolution** (§0.3) — the server under test and Hermod's client get a
  Hermod `DNSClient` pointed at the suite's authoritative server (BIND with
  the zone `acme.test`, or `pebble-challtestsrv`), so every name a test uses
  is in a zone the test owns. Both sides are done - the server's by T-S5,
  the client's by T-C11; tests that need no name use
  `127.0.0.1` and `::1` as identifiers (RFC 8738), which needs no resolution.
- **Peers** in three tiers, following NTS/SSH. Debian 13.7 candidates, as
  checked on 2026-11-26: certbot 4.0.0 (+ dns-rfc2136 4.0.0), lego **4.9.1**,
  acme.sh 3.1.1, pebble 2.6.0, dehydrated 0.7.2, uacme 1.7.6, bind9 9.20.
  Pinned upstream: lego 5.8.1 (5.7.0 until 2026-11-28), step-ca 0.30.2,
  Pebble 2.10.3, Boulder v0.20261117.0 (phase 5); certbot 5.10.0 and
  acme.sh 3.1.7 (phase 6); Posh-ACME 4.35.0 and win-acme 2.4.1 (phase 7).
  1. *Debian 13 packages* (`apt`) — gating in the nightly for certbot,
     acme.sh, Pebble, dehydrated, uacme and BIND.
  2. *Upstream, pinned* (`build/peers/pins.env` with version + SHA-256, or a
     tag and its commit): lego and step-ca release binaries, Pebble's beside
     Debian's, certbot in a venv from PyPI with every package by its hash
     (`certbot-requirements.txt`), acme.sh as a clone at its tag - all under
     `/usr/local/lib/pkiconformance`. **Gating as well** (§0.6), in the same
     lane: lego only from here (Debian's 4.9.1 of 2022 has neither ARI nor
     profiles); certbot, acme.sh and Pebble from both, each test class once
     per tier, the cells only upstream has in its upstream class - certbot
     5.10.0 reads ARI (4.1.0) and orders addresses (5.0), acme.sh 3.1.7 reads
     ARI, sends "replaces" and asks for profiles.
  3. *Docker*: Boulder's compose stack at a pinned tag and commit, the
     images of its tools, Vitess and Sunlight at the tags of its CI; the
     nightly's `boulder` lane, `Docker`.
- **Ports** — every peer on a random high port; `http01Port` of the PKI set to
  the client's listener (`--http-01-port`, `--http.port`, `--httpport`). One
  test per client keeps the real port 80 (`asRoot`) to cover the default path.
- **Recording** — `RecordingHandler`, the `HttpMessageHandler` of the
  client under test: every exchange kept, the evidence of a red test, and
  judged by `WireForm` (RawACME). No proxy: TLS needs no terminating.
- **Categories** — `Loopback`, `WSL`, `Docker`, `Online`, `Slow`, `KnownIssue`
  (an implemented feature deviates), `ToDo` (a feature not implemented yet).

---

## 7. Phases

| Phase | Content | Done when |
|---|---|---|
| 0 ✅ | *Done 2026-11-26, locally on Windows and natively in WSL; CI not run yet.* Submodules Norn, Urdr, WWCP_Node, WWCP_Core; slnx; build on Windows and in WSL with `SkipFrontendBuild`; Core skeleton (`Wsl`, categories, `IACMEServerUnderTest`, PKI fixture); CI skeleton; **spikes**: PKI over HTTPS, PKI in-process reachable from WSL | `dotnet build` green on both legs, one trivial interop test (lego registers an account) green in WSL |
| M ✅ | *Done 2026-12-13: Hermod #481, #484, #486, PKI `6933ca9`; the server and validation suites against both servers, the mutation blocks at Hermod's files; findings S-22 and S-23 closed.* *In Hermod and the PKI, not here:* the ACME server moves into Hermod with an issuer interface; the PKI plugs in its CA; T-S5 on the way. Here: `HermodACMEServer` as a second `IACMEServerUnderTest`, the pins advanced | the server suites green against both implementations |
| 1 ✅ | *Done 2026-11-26: 87 tests, no finding.* `RawACME` (`src/PKIConformance.Core/RawACME`: base64url, JWK, thumbprint, JWS, key authorization, EAB, key change, ARI id) + Codec tests | all RFC vectors green; Hermod ↔ RawACME ↔ PKI sign/verify in every direction |
| 2 ✅ | *Done 2026-11-26: 224 server and 40 validation tests, round 1 of the findings: S-1 to S-13 and V-1, 14 in all.* `RawACMEClient`, `ScriptedChallengeHost`, `ScriptedDNSServer`, `RawCSR`; Server + Validation conformance | ~150 tests; first findings round for the PKI |
| 3 ✅ | *Done 2026-11-26: 166 client tests, round 2 of the findings: C-1 to C-11 and M-1 to M-3, 14 in all; a tracker for every client ToDo.* `ScriptedACMEServer`, `BenchCA`, `BenchClock`; Client conformance | ~80 tests; first findings round for Hermod |
| 4 ✅ | *Done 2026-12-04. 2026-11-27: 122 interop tests natively in WSL, 116 green, the 6 red ones dns-01 at V-1; no new finding. 2026-11-28: dns-01 by the hooks of dehydrated and uacme, 6 tests, the 4 of a certificate red at V-1. 2026-12-04: the last cells, 17 tests - account keys of certbot and dehydrated, renewal by ARI of lego and uacme, tls-alpn-01 alone of dehydrated and uacme, dehydrated's refusal for want of a binding - all green; dehydrated 0.7.2 does not get to revoke by the certificate's key (it asks for an account of the key first, and is told accountDoesNotExist).* Interop A: certbot, acme.sh, dehydrated, uacme (Debian) and **lego** (pinned upstream v5) → PKI; BIND/RFC 2136; `bench-namespace.sh` | matrix §4.5 filled |
| 5 ✅ | *Done 2026-11-27: 108 interop tests natively in WSL, Boulder in Docker; round 3 of the findings: M-4; C-7 seen by Pebble and Boulder. 2026-12-04, the rest: 5 tests, all green - IPv6 against Boulder, its reuse of an authorization and its revocation as kept, step-ca's alreadyRevoked and its required binding; step-ca has no reuse of authorizations, and no keys of a binding outside Certificate Manager.* Interop B: Hermod → Pebble 2.6.0 and 2.10.3 (+ nonce storm, chains, alternate roots), step-ca, Boulder in Docker; certbot-vs-Pebble reference layout, kept as a fixture | matrix §4.6 filled |
| 6 ✅ | *Done 2026-11-27: certbot 5.10.0 and acme.sh 3.1.7 pinned beside Debian's, both tiers gating; the cells of certbot's ARI and addresses and of acme.sh's ARI, "replaces" and profiles filled; every interop test declares its cell, `InteropReport` renders `docs/INTEROP-MATRIX.md`; the nightly with the red cells, a `matrix` job and `against-submodule-masters`. The nightly green in all four lanes, nothing skipped; its matrix the one here, 273 ✅ · 13 ❌ of 286 interop tests, every red one a finding. The first two runs were red at their checks of skips only ("Learned in phase 6").* Upstream tier with pins; `InteropReport` → `docs/INTEROP-MATRIX.md`; nightly lanes incl. `against-submodule-masters` | matrix generated, nightly green |
| 7 ✅ | *Done 2026-11-28: Python's acme 5.10.0, driven by a script of the suite's, 5 tests green (key change, an authorization given up, badCSR, revocation by proof); the fuzzer of the PKI's server, 28 cases, round 4 of the findings: S-14 to S-19; Posh-ACME 4.35.0 and win-acme 2.4.1 natively on Windows, 47 tests, round 5: I-1, and the nightly's `windows` lane; Let's Encrypt staging, 4 tests green, opt-in; the mutation sweep of four blocks of the PKI, 362 mutants, the 130 survivors read one by one, 12 gaps closed by tests that kill them in pass 2, 1 open ([MUTATION.md](MUTATION.md)). The matrix 327 ✅ · 15 ❌ of 342 interop tests, every red one a finding. The nightly green in all five lanes, nothing skipped, the `windows` lane at its first run; its matrix 323 ✅ · 15 ❌ of 338, as no CI runs the 4 of Let's Encrypt's staging.* Optional: Posh-ACME and win-acme on the **Windows** leg (no WSL on hosted runners — real interop there too), Python `acme` driver for what no CLI does (key change, authz deactivation), Let's Encrypt staging, mutation sweep (`MUTATION.md`), JWS/JSON fuzzing of the PKI | as far as useful |

### 7.1 Phase M: the design (2026-12-11, for review)

**Where the server is today.** All of it in the PKI, 5,557 lines at PKI
`4ebb33e`: `HTTPAPI/PKIHTTPAPI.ACME.cs` (2,117: the resources of ACME, and
the operator's JSON API below `v1/pki/acme`), `Enrollment/ACMEState.cs`
(1,009), `ACMEJWS.cs` (788), `ACMESettings.cs` (732), `ACMEValidator.cs`
(701), `CommandLine/PkiACMECommand.cs` (210). Hermod has the client's side
alone (`Hermod/ACME`, 5,034 lines).

**How little of the PKI it uses.** `ACMEJWS`, `ACMEState` and
`ACMEValidator` use nothing of the PKI (Newtonsoft, BouncyCastle, Hermod's
`DNSClient` - all of them Hermod's already). The resources of ACME reach
the PKI at eleven places, all of them the CA's side:

| Where | What of the PKI |
|---|---|
| finalize | `ProblemOf(issuer)` (does the CA sign now?), `Store.TryIssueForNames(issuer, profile, CSR, CN, names, days, by)` → the certificate, or badCSR / serverInternal |
| certificate | `Store.ChainPEM(id)`, `Store.AlternateChainsPEM(id)` |
| revokeCert | `Store.Get(SHA-256 id)` (is it ours, is it a CA, revoked when), `Store.TryRevoke(id, reason, by)` |
| renewalInfo | `Store.Find()` / `Store.Load(id)`: a certificate by its serial and the key identifier of its issuer |
| directory | `WebInterfaceURL` (the `website` of `meta`) |
| every URL | `ProxyHostOf`, `ReachedOverHTTPS`: the base URL behind a trusted proxy |

and the settings name a CA (`ACMEProfile.IssuerId`) and a
`CertificateProfile` - the PKI's words for what is signed below which CA.

**The split.**

- **Into Hermod**, as `org.GraphDefined.Vanaheimr.Hermod.ACME.Server`
  (`Hermod/ACME/Server/`) - its own namespace, since the client's
  `ACMEAccount`, `ACMEOrder`, `ACMEAuthorization`, `ACMEIdentifier` and
  `ACMEProblem` are other things of the same names:
  - `ACMEJWS`, `ACMEState` (with its file, `accounts.json`, at a path the
    host gives - the PKI keeps passing its own, so no account is moved),
    `ACMEValidator`, all three as they are;
  - `ACMEServerSettings`: what of `ACMESettings` is ACME's - challenges,
    their ports, `allowedNames`, `externalAccountRequired`,
    `termsOfService`, `caaIdentities`, rate limits, and the profiles by
    name, their description and days; what a profile signs below is the
    issuer's to know, an opaque `IssuerProfile` it was given;
  - `ACMEServer`: the resources of ACME, registered on a Hermod `HTTPAPI`
    at a path the host gives, with a `BaseURL(Request)` and a log
    callback of the host's;
  - **`IACMEIssuer`**, what the eleven places above become - synchronous
    and in the Try-pattern, as the `PKIStore` is that it wraps:

    ```csharp
    public interface IACMEIssuer
    {
        Boolean TryCheck(ACMEServerProfile Profile, String Where,          // a profile of the settings,
                         out ACMEServerProfile? Checked, out String? Error); // in the issuer's own words
        String? WhyNot  (ACMEServerProfile Profile);                        // null: it signs now
        String  InWords (ACMEServerProfile Profile);                        // "server certificate"
        String  NameOf  (ACMEServerProfile Profile);                        // the CA's name, for the log
        Boolean TryIssue(ACMEServerProfile Profile, Byte[] CSR, String CommonName,
                         IReadOnlyList<String> Names, String SignedFor,
                         out ACMEIssuedCertificate? Certificate, out String? Error, out Boolean NotSaved);
        ACMEIssuedCertificate? Get           (String SHA256Id);              // ours? a CA? revoked when?
        ACMEIssuedCertificate? BySerialNumber(Byte[] Serial, Byte[] AuthorityKeyId); // ARI
        String?                ChainPEM          (String SHA256Id);
        IReadOnlyList<String>  AlternateChainsPEM(String SHA256Id);
        Boolean TryRevoke(String SHA256Id, Int32 Reason, String RevokedBy,
                          out ACMEIssuedCertificate? Revoked, out String? Error,
                          out String? Warning, out Boolean NotSaved);
    }
    ```

    `ACMEServerProfile(Issuer, Profile, ValidDays, Description)` carries
    the issuer's words as strings, which `ACMEServerSettings.TryParse`
    hands to `TryCheck`. `ACMEValidator` takes a `UserAgent` (Hermod's by
    default, the PKI passes its own).
- **Stays in the PKI**: the operator's JSON API (`v1/pki/acme`: settings,
  accounts, keys of bindings - its permissions are WWCP_Node's, and it
  reads and changes Hermod's `ACMEState`), `pkiACME`, the "acme" of the
  configuration file in the format it has (parsed into Hermod's settings
  and the PKI's map of profile → CA, `CertificateProfile`, days), and
  `PKIACMEIssuer : IACMEIssuer` over the `PKIStore`.

**In four steps, each green before the next.**

1. **Hermod** (a pull request, as #447 to #474): `ACME/Server/` - the four
   classes moved, `ACMEServerSettings`, `IACMEIssuer`, `ACMEServer` - and
   HermodTests of their own for what is new (the issuer's seam).
   Additive: nothing of Hermod changes, the PKI builds as it did. *✅
   Hermod #481 (2026-12-11, merged as `8379c04a`):
   `ACMEServer` (`AttachTo(HTTPServer)` / `RegisterAt(HTTPAPI)`, a `Root`
   callback for the proxy's scheme and host, a `Website`, an
   `ACMEServerLogger`), `ACMENames`, and `HermodTests/ACME/Server` - a
   `TestACMEIssuer` of one ECDSA root and eight tests through Hermod's own
   client: http-01 for an address, dns-01 for a wildcard as a named profile,
   a profile the issuer refuses, an issuer that signs nothing now
   (serverInternal), a CSR refused (badCSR) and one not kept
   (serverInternal), revocation once (alreadyRevoked), renewal information
   by serial number and key identifier, no settings → 404. Two mutants of
   the seam (WhyNot ignored, badCSR/serverInternal swapped) are killed.
   Hermod's 119 ACME tests green; the PKI and the suite build unchanged.*
2. **The PKI**: its copies taken away, Hermod's `ACMEServer` hosted with
   `PKIACMEIssuer`; the operator's API over Hermod's state. The gate is the
   whole suite against the PKI, unchanged and green - 1,094 of 1,096 in
   WSL, interop B, the Windows gate, the PKI's 305 - and the sweep's
   `operator` block still killing its 34. The moved code is the same code,
   so a test that goes red is a mistake of the move, not a finding.
   *✅ PKI `6933ca9` over Hermod `cf5c4386` (2026-12-11): `PKIACMEIssuer` over the
   `PKIStore` (the PKI's words for a profile: a CA's fingerprint, "server"
   or "client"), `ACMESettings` a facade of Hermod's settings in those
   words, `PKI.ACMEServer` hosted at `/acme` with the PKI's proxy root, web
   interface and log; `PKIHTTPAPI.ACME.cs` 2,117 → ~360 lines, the
   operator's API alone; `ACMEJWS`, `ACMEState`, `ACMEValidator` of the PKI
   gone. One gap of Hermod's surface: the operator deactivates an account,
   and `ACMEAccount.Status` is Hermod's to set - `ACMEState.TryDeactivate`
   (Hermod #484, with a HermodTest). The PKITests and the codec tests take
   Hermod's types by their aliases; three lines of `ACMETests` compare a
   profile as text. The sweep's `operator` block points at Hermod's
   `ACMEState.cs` and kills its 34 of 37, the 3 left equivalent as before;
   its guard now asks Hermod's assembly to be rebuilt for a mutant of
   Hermod's, since the PKI is not rebuilt for a change within a method of
   Hermod. Green: the PKI's 305; in WSL codec 90, validation 61, diagonal
   60, server 367 + 2 skipped, client 173, interop B 129, interop A 214 +
   47 skipped. Found on the way, the bench's own: under WSL, killing
   wsl.exe left named running (a hang-up is a reload to named), holding
   its ports and its log - `Bind` now ends it by its configuration's path,
   and `Peer.Read` reads a log its peer still writes.*
3. **The suite**: `HermodACMEServer`, a second `IACMEServerUnderTest` -
   Hermod's `ACMEServer` with an issuer of the bench's (`BenchCA`, as the
   client tests have) - and `ServersUnderTest.All = [ PKI, Hermod ]`. The
   server and validation suites run against both; what is the PKI's alone
   (the CRL and OCSP addresses of `RevocationStatusTests`, the operator's
   API) is said so per server, not skipped silently. What Hermod's server
   does differently from the PKI's is a finding of Hermod's.
   *✅ Hermod `b58ad647` (2026-12-11): `HermodACMEServer` - Hermod's `ACMEServer` on one of
   Hermod's HTTPS servers with the bench's TLS, its state in a file of its
   own, restarted on it at the same port - and `BenchACMEIssuer`, an
   `IACMEIssuer` over `BenchCA` that signs "server" and "client" below the
   issuer "bench", with the PKI's choice of keys, a second chain where asked,
   and what it signed in memory across restarts. The options are the
   settings' JSON of both servers (`ACMEServerOptions.SettingsJSON`).
   `ServersUnderTest.All = [ PKI, Hermod ]`; the interop tests of real
   clients stay with the PKI (`ServersUnderTest.OfInterop`) - Hermod's
   server in their matrix is a step of its own. Against Hermod, of 369
   server tests 363 green, `RevocationStatusTests` ignored as the PKI's
   alone (a CRL and an OCSP responder are the issuer's), 2 skipped as
   against the PKI, and one red: finding S-22, `"website": null` in the
   directory's `meta` - fixed by Hermod #486, with a HermodTest, and green
   at its merge. Of 58 validation tests 58 green.*
4. **The rest**: the codec tests' aliases (`PKIJWS`, `PKIProblem`) at
   Hermod's names, the mutation blocks at Hermod's files, T-S8 ✅.
   *Done (2026-12-12): the codec tests name the server's types `ServerJWS`,
   `ServerProblem`, `ServerIdentifier` and `ServerValidator`, beside the
   client's `Hermod...`, and their tests of it `Server_...`; 89 green and
   the one skip. The blocks `jws`, `state`, `validator` and `api` (with
   `ACMENames.cs`) plant Hermod's files, their results named by Hermod's
   commit, `operator` by the PKI's; a sweep checks every repository of its
   block clean. Two mutants each of `validator` and `jws` at Hermod
   `b58ad647`: 3 killed, `UseProxy = true` survives, as no proxy is there.
   A whole sweep - 64 mutants of `validator`, 66 of `jws`, and `state` and
   `api` - against the server suite of both servers, 193 s a clean run, is
   a day. T-S8 ✅.*
   *The sweep (2026-12-12 and 13, MUTATION.md, "Again at Hermod
   `b58ad647`"): 466 mutants, 21 refused by the compiler, 106 survived
   pass 1. Five were gaps, each closed by a test that kills it in pass 2 -
   an Ed25519 signature not of 64 octets, a redirect to HTTPS on another
   port, a CAA property not both critical and unknown, a new order at its
   Retry-After, an alternate chain that names itself. `api` has two judges
   now: 9 of its survivors, the CAA check at the finalization and
   tls-alpn-01, only the validation tests see, and 3 of them they kill. The
   block `operator` takes `TryDeactivate` and `TryNewExternalAccountKey`
   as well: 36 of 44 killed. 98 survive, read one by one, no gap open.
   Found on the way: finding S-23, the state file's dates read by the
   culture of the process - after a restart, what was kept from the 13th to
   the 31st of a month is gone where the culture names the day first;
   closed at Hermod `3f6a9176` (pull request 499, the fix `a5f627f2`),
   `RestartDateTests` without KnownIssue.*

**Decided by the review** (my proposal first):

- the namespace `Hermod.ACME.Server` (or the client's namespace, with
  `Server` in every name);
- `ACMEState` keeps its file itself, at the host's path (or an
  `IACMEStateStore` the PKI implements);
- the operator's API stays in the PKI (or a JSON API of Hermod's own);
- the PKI's configuration file keeps its format (or Hermod's settings
  written as they are).

---

## 8. Running the suite

```
dotnet test PKIConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Windows&TestCategory!=Docker&TestCategory!=KnownIssue&TestCategory!=ToDo"
dotnet test PKIConformanceTests.slnx --filter "TestCategory=WSL&TestCategory!=KnownIssue&TestCategory!=ToDo"
dotnet test interop/PKIInterop.ACMEServers.Tests --filter "TestCategory=Docker&TestCategory!=KnownIssue&TestCategory!=ToDo"
dotnet test PKIConformanceTests.slnx --filter "TestCategory=KnownIssue|TestCategory=ToDo"
dotnet test PKIConformanceTests.slnx --filter "TestCategory=Windows&TestCategory!=KnownIssue&TestCategory!=ToDo"
PKICONFORMANCE_ONLINE=1 dotnet test interop/PKIInterop.PublicCAs.Tests --filter "TestCategory=Online"
dotnet run --project InteropReport -- <the TRX files of one run, or their directory>
python build/mutation/sweep.py <jws|state|api|validator|operator> [--survivors]
```

`build/peers/setup-windows.ps1 -Check` lists what the Windows leg is missing.
The Online run is opt-in: no CI runs it, and it opens two accounts at Let's
Encrypt's staging. Its tests skip unless `PKICONFORMANCE_ONLINE=1` is set -
a filter alone did not keep it at home: a full run without one, on
2026-12-04, went to staging unasked.

`build/peers/setup-wsl.sh --check` lists what is missing in WSL and how to get it.

**The matrix** - `docs/INTEROP-MATRIX.md` - is generated, never written: every
interop test names its cell (`[Cell(InteropCells.…)]`), and its fixture's
SetUp writes a line of it into the test's output - the matrix, the peer and
its version, the PKI's or Hermod's commit, the cell, the finding or ToDo of
a red one - because a TRX file keeps a test's output but not its categories
or properties. `InteropReport` reads the lines out of the TRX files: a table
per matrix, its rows in the order of `InteropCells`, a column per peer; a red
test without a finding or a ToDo makes its exit code 1. The copy in the
repository is of a run natively in WSL and Boulder's in Docker, the red
cells included.

CI as in the siblings: `ci.yml` on `windows-latest` and `debian:13` with the
offline set. `nightly.yml`:

- `peers` - the WSL set natively on Debian, both tiers of peers, red on any
  skip; then KnownIssue and ToDo, informational, and which of them pass
  (`build/closable.sh`) in the job's summary;
- `boulder` - the Docker lane on the runner itself (Boulder by
  `setup-wsl.sh --only-boulder`), red on any skip, and its KnownIssue;
- `windows` - the peers of Windows, Posh-ACME and win-acme, natively on
  `windows-latest` (by `setup-windows.ps1`), red on any skip, and their
  KnownIssue;
- `matrix` - `InteropReport` over the TRX files of the three, into the job's
  summary and an artifact; red at an unexplained red test;
- `against-submodule-masters` - every submodule at its master, how many
  commits past its pin and which, the offline set and the WSL set red on any
  failure or skip, and which KnownIssue and ToDo pass there.

---

## 9. Findings protocol

As in SMTP, with prefixed IDs, because the fixes land in two repositories:
**S-** PKI ACME server, **V-** PKI validator, **C-** Hermod ACME client,
**M-** Hermod certificate manager, **I-** interop-only (a peer's behaviour the
RFC allows and one side does not cope with). Grouped in rounds; each finding
has the RFC quote, the mechanism with `File.cs:line` at the pinned revision,
the tests (`[Property("Finding", "S-3")]`, `KnownIssue` while open), and the PR
that fixed it in `OpenChargingCloud/PKI` or `Vanaheimr/Hermod`. A fix is closed
by a "Pin PKI <sha8>: …" / "Pin Hermod <sha8>: …" commit that removes
`KnownIssue`. Triage of a red test: suite defect, implementation deviation, or
RFC ambiguity — the last goes to "Interpretations" with the reading chosen.

The first closings, 2026-12-05: V-1 by PKI `e18938d`, C-1 to C-11 and M-1
to M-4 by Hermod `77a9c718` (pull request 375, pinned at its merge
`bf14df70`) - 16 of 36; their entries moved to "Closed" in
[FINDINGS.md](FINDINGS.md). The same day the rest, at PKI `2904adf8`: S-1 to
S-12, S-14 to S-19 and I-1 fixed in `OpenChargingCloud/PKI`, S-13 closed by
design - 36 of 36; and S-20, seen in the test of S-13, by PKI `435f4e6`.

---

## 10. Open decisions

Decided on 2026-11-26 and 2026-11-27: see §0. Still open:

1. **Let's Encrypt staging**: is there a public test name with a DNS API whose
   credentials could live in a CI secret? Without one, Layer 4 stays manual.
   *Phase 7: what needs no name runs, opt-in (`PKIInterop.PublicCAs.Tests`,
   category Online): the directory and accounts. Orders, and with them
   authorizations, certificates, revocation and ARI, still wait for such a
   name.*
