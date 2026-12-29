# PKI ACME Conformance & Interoperability Test Suite

[![CI](https://github.com/Vanaheimr/PKIConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/PKIConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/PKIConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/PKIConformanceTests/actions/workflows/nightly.yml)

An independent .NET 11 test solution that measures both ends of ACME
(RFC 8555) as this family implements them - **Hermod's ACME client** and **the
PKI's ACME server** - against the RFCs and against real implementations:
lego, certbot, acme.sh, dehydrated, uacme and Python's acme of Linux, and
Posh-ACME and win-acme of Windows, as clients of the server; Pebble,
step-ca, Boulder and Let's Encrypt's staging as servers for the client; and
the diagonal, Hermod's client against the PKI's server, every request and
every answer judged by the suite.

Hermod, the PKI and what they need (Styx, Norn, Urdr, WWCP_Node, WWCP_Core,
MetrologicalCBOR.NET, COSE.NET, TOTP.NET) are consumed as git submodules
under `libs/`, so the suite can act as an unbiased referee and be run against
any revision of them. Every assertion is checked against something that is
neither Hermod nor the PKI: codecs of the suite's own, RFC vectors, openssl,
and the peers.

- [PLAN.md](PLAN.md) - what is tested, how, in which order, and the ToDos
- [FINDINGS.md](FINDINGS.md) - where the implementations deviate from the RFCs
- [MUTATION.md](MUTATION.md) - what the suite would notice: the mutation
  sweep of the ACME server's code, survivor by survivor

**State (2026-12-15, PKI `b4169738`, Hermod `4ea216f6`):** phases 0 to 7
and M done, and the diagonal of §4.7. Since Phase M the ACME server is
Hermod's and the PKI hosts it with its CA; the server and validation suites,
and the real clients, run against both servers - the PKI, and Hermod's
server with the bench's CA. In CI and the nightly, on Debian 13, 1743 ✅ ·
0 ❌ · nothing skipped: 90 codec, 743 server, 125 validation, 173 client;
423 interop of six real clients against both servers - certbot 4.0.0 and
5.10.0, Python's acme 5.10.0, lego 5.8.1, acme.sh 3.1.1 and 3.1.7,
dehydrated 0.7.2, uacme 1.7.6 -, 129 of Hermod against four real servers -
Pebble 2.6.0 and 2.10.3, step-ca 0.30.2, Boulder in Docker -, and 60 of the
diagonal, Hermod against the PKI in one process. On Windows, the same
suites, and Posh-ACME 4.35.0 and win-acme 2.4.1 against both servers, 94 ✅
of 94. Opt-in, 4 ✅ of Hermod against Let's Encrypt's staging. Cell by cell
in [docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md), generated from the runs:
706 ✅ of 706 interop tests, tls-alpn-01 among them both ways; the ten real
clients against Hermod's server, 256 ✅ of 256, its table the PKI's cell for
cell. **No finding is open, and no test is red**: the ToDos with trackers
are all done, and T-S8 as well, the move of the server into Hermod.
**All 40 findings are closed** ([FINDINGS.md](FINDINGS.md)):
- V-1, dns-01 that never validated, by PKI `e18938d`. It is now green for
  seven real clients, wildcards too.
- The 15 of Hermod's client and certificate manager, C-1 to C-11 and M-1
  to M-4, by Hermod `77a9c718`.
- S-1 to S-12, S-14 to S-19 and I-1 by PKI `da70b13`, `d67bad6`,
  `d092ebf` and `2904adf`.
- S-13 by design: a PKI of several profiles and no default asks every
  order to name its profile.
- S-20, seen in the test of S-13, by PKI `435f4e6`: an order of a PKI of
  one profile now names the profile it gets.
- S-21, seen when the bench first sent requests at once, by PKI
  `4cdc1d0`: of requests of one key at once, every one after the first is
  answered 200 with the account's URL, not 401.
- S-22, seen when the server suites first ran against Hermod's server, by
  Hermod `a77622a5`: the directory's `meta` names a `"website"` only where
  there is one, not `null`.
- S-23, seen by the mutation sweep at Hermod's server, by Hermod
  `a5f627f2`: what the server kept, written from the 13th of a month on,
  was gone after a restart where the process's culture names the day first.

The real clients of Linux found nothing new in the PKI, Python's acme
neither, and nothing in Hermod's server either; the real servers found one
thing in Hermod's client, M-4 (privkey.pem without the final newline of
certbot's), and saw C-7 again.
The mutation sweep ([MUTATION.md](MUTATION.md)) plants Hermod's server code
since Phase M, judged against both servers: at Hermod `b58ad647` the suite
kills 347 of the 445 mutants the compiler takes, and of the 98 that survive
none is a gap - five gaps were closed by new tests, and the sweep found
S-23. Before the move, at PKI `f5894b17`, it killed 281 of 377 (230 of 348
at `ba8324a9`, before the fixes); of the 96 that survived, none was a gap
of the suite: they change nothing, are not stated by the RFCs, or lie
outside an ACME suite's reach. That sweep found three
gaps, all closed: a 405 without its `Allow`, `"reason": 0`, and a
commonName of more than 64 characters, which needed names the bench can
prove by dns-01. A server offering one challenge type alone killed four
more, and a certificate signed outside ACME closed the last gap, a
certificate of no names. A clock the bench moves killed five mutants of
when orders, authorizations and nonces expire; a restart of the server
and a disk that fails, five of what it keeps; requests sent at once,
three of the races, and finding S-21; a challenge host that answers over
TLS, the certificate of HTTPS behind a redirect. The operator's API beside
ACME, which no ACME client reaches and the PKI keeps, is the PKI's own
tests': at PKI `6933ca99` they kill 36 of its 44 mutants.

S-3 and S-19 differed by platform, and their tests are one per leg, against
each server: the nightly runs the 4 tests of Windows on Windows, where the
4 of Linux skip; so do the interop tests of Linux, the test of a
certificate dated 0001, which Windows cannot load, and the one of a key
file's POSIX mode.
## Running

```
dotnet test PKIConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=Windows&TestCategory!=Docker&TestCategory!=KnownIssue&TestCategory!=ToDo"
```

The interop tests need the peers. Inside WSL (or on any Debian 13):

```
wsl -u root sh build/peers/setup-wsl.sh
wsl sh build/peers/setup-wsl.sh --check
```

A peer inside WSL reaches a server of a Windows test process only through
WSL's NAT and the Windows firewall, which usually says no; those tests then
skip and say so. Run them inside WSL instead, from a copy of the checkout in
the Linux file system (results land in `artifacts/` here as usual):

```
wsl sh build/test-in-wsl.sh -c Release --filter "TestCategory=WSL"
```

The run happens in a user and mount namespace of its own
(`build/bench-namespace.sh`, no root needed): there the names of the bench -
`acme.test`, `www.acme.test`, `n01.acme.test` to `n16.acme.test` - resolve to
the loopback, for a client or its hook that resolves a name of its order
itself (the PKI resolves through Hermod's DNSClient since T-S5); and uacme,
which takes no CA file, finds the bench's root in the system's bundle. The system's `/etc/hosts` and CA
bundle are never touched.

Hermod's client against Boulder, Let's Encrypt's own server, needs its
Docker compose stack - several GB of images - and a Docker daemon in WSL:

```
wsl -u root sh build/peers/setup-wsl.sh --with-boulder
```

```
wsl sh build/test-in-wsl.sh -c Release --filter "TestCategory=Docker"
```

The stack takes a few minutes to start, and is stopped after the tests;
`PKICONFORMANCE_KEEP_BOULDER=1` in the environment keeps it running for the
next run.

The peers of Windows - Posh-ACME and win-acme - run natively on Windows,
against the server in the test process on the loopback, no WSL between
them. They are installed for the current user into
`%LOCALAPPDATA%\pkiconformance`, each download checked against the hash its
publisher publishes, and run with a configuration of their own per test:

```
powershell -ExecutionPolicy Bypass -File build\peers\setup-windows.ps1
```

```
dotnet test PKIConformanceTests.slnx --filter "TestCategory=Windows"
```

Hermod against Let's Encrypt's staging, over the internet - opt-in; a run
opens two accounts there. Its tests skip unless `PKICONFORMANCE_ONLINE=1`
is set, whatever the filter:

```
$env:PKICONFORMANCE_ONLINE = "1"
dotnet test interop\PKIInterop.PublicCAs.Tests --filter "TestCategory=Online"
```

The fuzzer of the server (`conformance/PKIConformance.ACME.Server.Tests/Fuzzing`)
is part of the default run: 200 spoiled requests a case, seeded, and
`PKICONFORMANCE_FUZZ_ITERATIONS` for a deeper one. The mutation sweep of
the PKI's ACME code, which grades the suite itself (`MUTATION.md`), runs a
block at a time, for hours, in a mirror of the checkout:

```
python build\mutation\sweep.py jws
```

The interop matrix, [docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md), is
generated from the TRX files of a run - every interop test writes the cell
it is into its output:

```
dotnet run --project InteropReport -- artifacts/
```

A test of several runs in there counts once, as it came out in the last.

## Test categories

| Category | Needs | Run with |
|---|---|---|
| *(none)* | nothing but loopback | the default filter above |
| `WSL` | the peers, inside WSL or natively on Linux | `build/test-in-wsl.sh --filter "TestCategory=WSL"` |
| `Windows` | Windows, and its peers (`setup-windows.ps1`) | `--filter "TestCategory=Windows"` |
| `Docker` | a Docker daemon and Boulder's stack (`setup-wsl.sh --with-boulder`) | `build/test-in-wsl.sh --filter "TestCategory=Docker"` |
| `Online` | the internet (Let's Encrypt staging) | `--filter "TestCategory=Online"` and `PKICONFORMANCE_ONLINE=1` |
| `KnownIssue` | - | red until the finding is fixed |
| `ToDo` | - | red until the feature is implemented |

## Layout

```
src/PKIConformance.Core/                 servers under test, peers, WSL bridge, gating
src/PKIConformance.Core/RawACME/         the reference codec: no Hermod, no PKI, System.Text.Json
src/PKIConformance.Core/Scripted/        RawACMEClient, ScriptedACMEServer, the bench's web and name servers, CA and clock
src/PKIConformance.Core/Peers/           the peers: clients, servers, BIND, challtestsrv, the recording and its judge
conformance/PKIConformance.ACME.*.Tests/ offline, loopback only
interop/PKIInterop.ACMEClients.Tests/    real clients against the PKI - of Linux, and of Windows natively
interop/PKIInterop.PublicCAs.Tests/      Hermod against Let's Encrypt's staging (Online)
interop/PKIInterop.ACMEServers.Tests/    Hermod against real servers
interop/PKIInterop.Diagonal.Tests/       Hermod against the PKI, in one process: requests and answers judged
InteropReport/                           the TRX files of a run → docs/INTEROP-MATRIX.md
fixtures/                                what real peers wrote, as references: certbot's live/
build/                                   shared MSBuild settings, peers, scripts, the mutation sweep
libs/                                    the submodules
```

`Directory.Build.rsp` switches off the PKI's npm/webpack frontend build for
every `dotnet build` and `dotnet test` in this tree.

## Conventions

- Every test fixture names the RFC section it verifies, `[Property("RFC", "8555 §7.2")]`,
  and its doc comment quotes the requirement and says why it exists; each test
  says the requirement level, `[Property("Level", "MUST")]`.
- Server tests take the server from `ServersUnderTest`, never a product
  directly: the same tests run against the PKI and against Hermod's server
  with the bench's CA.
- Assertions use the constraint model, and their messages carry the evidence:
  the server, its answer, the peer's output.

## License

Apache License 2.0, see [LICENSE](LICENSE).
