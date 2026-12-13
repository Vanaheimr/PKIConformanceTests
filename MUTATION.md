# Mutation sweep

What the suite would notice if the PKI's ACME server were wrong: one small
error at a time is planted into the server's code, and the suite is run
against it. A test that fails has **killed** the mutant. A mutant that no
test notices has **survived**: either nothing in the suite is watching that
line, or the change makes no difference (an *equivalent* mutant), and only
reading the line tells the two apart. This file is that reading, at PKI
`ba8324a9`, and the sweep again at `f5894b17`, after the fixes of the
findings: what changed, the gaps it found, and what the bench reaches since
([Again at `f5894b17`](#again-at-f5894b17)). Since Phase M the server is
Hermod's, and the PKI hosts it: the sweep again at Hermod `b58ad647`
([Again at Hermod `b58ad647`](#again-at-hermod-b58ad647)). Line numbers in
[The blocks](#the-blocks) are those of `ba8324a9`.

Paths below are relative to `libs/PKI/PKI/`, up to the section on Hermod,
which names its own. Results, one line per mutant, are in
`build/mutation/results/<block>-<commit>.tsv` (pass 1), named by the PKI's
commit and since Phase M by Hermod's, and `...-pass2.tsv` to
`...-pass6.tsv` (the passes after it).

## Method

- **The mutants** (`build/mutation/genmut.py`): DNSConformanceTests'
  catalogue of regular-expression operators, plus three for the way the PKI's
  ACME code is written:
  - `&&` and `||` turned into each other;
  - `==` and `!=` turned into each other;
  - `<`, `<=`, `>` and `>=` moved by one;
  - `true` and `false` turned into each other;
  - **new:** `is null` and `is not null` turned into each other;
  - **new:** a negation taken away, as in `if (!jws.SignedBy(jwk)) throw`.

  Comments and string contents are never mutated. `<` and `>` count only
  with a blank before them, so the angle brackets of generic types are left
  alone. Stryker.NET has not run on this family's code; the regex operators
  are most of its value and none of its ceremony.
- **One block at a time** (`build/mutation/sweep.py`). A block is one file of
  the PKI and its *judge*: the cheapest test project that exercises it.

  | Block | File | Judge |
  |---|---|---|
  | `jws` | `Enrollment/ACMEJWS.cs` | `PKIConformance.ACME.Server.Tests` |
  | `state` | `Enrollment/ACMEState.cs` | `PKIConformance.ACME.Server.Tests` |
  | `api` | `HTTPAPI/PKIHTTPAPI.ACME.cs` | `PKIConformance.ACME.Server.Tests` |
  | `validator` | `Enrollment/ACMEValidator.cs` | `PKIConformance.ACME.Validation.Tests` |

- **The judge leaves out tests tagged `KnownIssue` and `ToDo`**. Those fail
  on the clean PKI already, so a mutant could hide behind them. The baseline
  run must pass in full, or the sweep does not start. The fuzzer runs 20
  requests per case instead of 200 (`PKICONFORMANCE_FUZZ_ITERATIONS`). It is
  seeded as always, and cheaper per mutant.
- **Verdicts**:
  - **KILLED**: a test failed, or the judge ran a different number of tests
    than the baseline.
  - **SURVIVED**: every test passed.
  - **NOT-VIABLE**: the compiler refused the mutant, for example a pattern
    variable used after `||`.
  - **TIMED-OUT**: the run took longer than ten times the clean run. This
    counts as killed, because a server that hangs has been noticed.
  - **STALE-BINARY**: the PKI the judge loads was not rebuilt. None occurred.
- **In a mirror of the repository** (`PKICONFORMANCE_MUTATION_TREE`), synced
  before every block. A block takes hours, and the checkout stays usable
  meanwhile; a sweep cut short never leaves a mutant in `libs/PKI`. A sweep
  measures a commit: it refuses to run while `libs/PKI` has changes of its
  own.
- **Pass 2** (`--survivors`) plants only the survivors of pass 1 again,
  against the tests written since. A gap counts as closed when the test
  written for it kills its mutant.
- **The block `operator`** is the one whose judge is not the suite's: the
  operator's JSON API beside ACME and the key of a binding it takes away,
  planted between two markers of each file, judged by the PKI's own
  `ACMETests` ([The operator's side](#the-operators-side-at-eb99742b)). There
  a sweep asks only of the PKI's code, `libs/PKI/PKI`, to be its commit's:
  its tests are the judge, and may be newer.

```
python build\mutation\sweep.py jws
python build\mutation\sweep.py jws --survivors
python build\mutation\sweep.py operator
```

## Results

Pass 1, 2026-11-27 and 28, Windows 11, PKI `ba8324a9`:

| Block | Mutants | Killed | Timed out | Not viable | Survived |
|---|---|---|---|---|---|
| `jws` | 45 | 36 | 0 | 0 | 9 |
| `validator` | 15 | 7 | 0 | 0 | 8 |
| `state` | 74 | 28 | 1 | 1 | 44 |
| `api` | 228 | 141 | 5 | 13 | 69 |
| **all** | **362** | **212** | **6** | **14** | **130** |

Pass 2, 2026-11-28, the same PKI commit, against the tests written for the
gaps of pass 1:

| Block | Survivors of pass 1 | Killed now | Survive |
|---|---|---|---|
| `jws` | 9 | 3 | 6 |
| `validator` | 8 | 1 | 7 |
| `state` | 44 | 0 | 44 |
| `api` | 69 | 8 | 61 |
| **all** | **130** | **12** | **118** |

The 12 mutants killed are exactly the 12 gaps closed: each new test kills the
mutant it was written for, and no other survivor fell to them. Of the 348
mutants the compiler took, 230 are now killed (218 after pass 1). Of the 118
that survive, one is a gap still open; the reading below explains the other
117.

### What survived, by kind

| Kind | `jws` | `validator` | `state` | `api` | All |
|---|---|---|---|---|---|
| Equivalent: no behaviour changes, or only a log line or the text of a problem | 6 | 3 | 9 | 9 | 27 |
| Behind a finding: the code is never reached because of V-1 | | 3 | | 2 | 5 |
| Outside the suite's reach: the operator API, time, persistence, races | | | 33 | 33 | 66 |
| Not stated by the RFCs, or a limit of the PKI's own | | | 2 | 9 | 11 |
| Needs a bench the suite does not have yet: TLS on the challenge host, names it can prove, another configuration | | 1 | | 7 | 8 |
| **Gap, closed by a test** | **3** | **1** | | **8** | **12** |
| **Gap, open** | | | | **1** | **1** |
| **Survived** | **9** | **8** | **44** | **69** | **130** |

## Again at `f5894b17`

Pass 1, 2026-12-05, Windows 11, PKI `f5894b17`. Between the two commits lie
the fixes of every finding of the PKI (FINDINGS.md): 30 more mutants, in
code that is new, or rewritten.

| Block | Mutants | Killed | Timed out | Not viable | Survived | At `ba8324a9`, after pass 2 |
|---|---|---|---|---|---|---|
| `jws` | 58 | 53 | 0 | 0 | 5 | 6 of 45 |
| `validator` | 15 | 10 | 0 | 0 | 5 | 7 of 15 |
| `state` | 77 | 31 | 1 | 1 | 44 | 44 of 74 |
| `api` | 242 | 159 | 5 | 14 | 64 | 61 of 228 |
| **all** | **392** | **253** | **6** | **15** | **118** | **118 of 362** |

A mutant of one sweep is the mutant of the other when its operator, its line
and its change are the same; the line number is not, as the code moved.
Matched so:

- **Every survivor of `ba8324a9` that still survives** is read as before,
  under [The blocks](#the-blocks), at its old line.
- **Killed since**:
  - `jws` L141, `IsPostAsGet`, which pass 2 called equivalent. The server
    uses it now, for the POST-as-GET of the directory and of newNonce (S-5),
    and `A_POST_as_GET_Of_newNonce_Is_Answered_With_A_Nonce` kills it.
  - `validator` L238 and L241 (now L241, L244), dns-01's lookup and its
    comparison, behind V-1 until its fix. The tests of dns-01 kill both.
- **New, and killed**: all 15 of `jws` (the header's `b64`, `crit`, `jwk`
  and `kid`, the base64url alphabet, the key types), the 3 of `state`
  (`IsBeingReplaced`, S-11), and 17 of the 20 of `api` (ARI's `replaces`,
  an IP address, a CSR's commonName and key, a `reason` beyond 32 bits).
- **Behind V-1 no more, and surviving still**:
  - `validator` L102 (now L105), `ForceUpdate: true`, a TXT lookup past
    Hermod's cache. A lookup from the cache differs only when a record
    changes between two validations of one name, within its TTL. Not stated
    by the RFCs.
  - `api` L1267's negation and L1268 (now L1371, L1372), the commonName
    picked among wildcards: see pass 3, below.
- **New, and surviving (3)**, all in `api`:
  - **Gap, closed**: L1921, `if (Allow is not null)`. Turned around, a 405
    comes without its `Allow`, which RFC 9110 (section 15.5.6) asks for with
    a MUST. `A_GET_Is_Answered_405_malformed` looked at the status and the
    type only. Test: `A_405_Names_POST_In_Its_Allow`.
  - **Gap, closed**: L1509, `code is >= 0` as `> 0`. A server that refused
    `"reason": 0` but took a revocation without a reason passed: no test
    named reason 0. Test: `A_Revocation_Of_reason_0_Is_Taken_As_One_Without`
    (SHOULD: RFC 8555 gives 0 to a revocation without a reason, and a
    server may refuse reasons).
  - **Equivalent**: L1509, `<= Int32.MaxValue` as `<`. A reason of
    `Int32.MaxValue` is badRevocationReason either way.
- **The gap still open**: L1377, now L1481, a certificate of no names.
  Closed in pass 5.

Pass 2 of `api`, the same day and commit, plants its 64 survivors again
against the two tests: the 2 mutants killed are exactly the 2 gaps closed,
and no other survivor fell to them. Of the 377 mutants the compiler took at
`f5894b17`, 261 are killed and 116 survive: one is the gap still open, and
the reading explains the other 115.

### Pass 3: names the bench can prove

The bench of `PKIConformance.ACME.Server.Tests` now proves names too: a name
server of its own (`ScriptedDNSServer`) is the server's DNSClient, and the
raw client proves a name, or a wildcard, by dns-01 there
(`ReadyOrderByDNS01Async`). `NameTests` has 5 tests: a name, a wildcard
beside its base name, and `No_commonName_Has_More_Than_64_Characters` in
three cases (RFC 5280, appendix A, `ub-common-name`).

Pass 3 of `api`, 2026-12-06, the same commit, plants the 64 survivors of
pass 1 against them (`api-f5894b17-pass3.tsv`): 3 killed, the 2 of pass 2
and one more, and no other.

The five survivors of the commonName (`ba8324a9` L1265, L1267 ×3, L1268;
`f5894b17` L1369, L1371 ×3, L1372) are now within the bench's reach:

- **Gap, closed**: L1371, `&&` as `||`. A name longer than 64 characters
  became the commonName when it was the first ordered. Killed by all three
  cases of `No_commonName_Has_More_Than_64_Characters`.
- **Not stated by the RFCs (4)**: L1369 `<`, L1371 `<`, L1371's negation
  and L1372 `<` change only *which* name the commonName is: the CSR's of
  64 characters or one ordered, a name or a wildcard, the first that fits
  or another. Each is a commonName RFC 5280 allows, of a name of the
  certificate. Which one a server picks is its own courtesy.

Seen on the way, and no finding: where no name ordered fits in 64
characters, the PKI cuts the first one to 64 (`names[0][..64]`). The
commonName is then `xxx...x.long.`, a name the certificate does not hold and
the CA never validated. RFC 5280 and RFC 8555 say nothing against it. The
CA/Browser Forum's Baseline Requirements do (7.1.4.3: a commonName is one of
the subjectAltNames). Boulder leaves the commonName out then.

Of the 377 mutants the compiler took at `f5894b17`, 262 were killed then and
115 survived: one the gap still open, and the reading explains the other
114.

### Pass 4: a server of one challenge type

`ChallengeTypeTests` starts the server under test twice more, once offering
http-01 alone, once dns-01 alone (RFC 8555, section 8: which challenges to
offer *"is a matter of server policy"*). 3 tests each: every authorization
offers the one type and no other; the identifier it proves is proven by it,
and the order is ready; an identifier it cannot prove (a wildcard where only
http-01 is offered, an address where only dns-01 is) is refused, as section
7.4 asks.

Pass 4 of `api`, 2026-12-06, the same commit, plants the 64 survivors of
pass 1 against them (`api-f5894b17-pass4.tsv`): 7 killed, the 3 of pass 3
and 4 more, and no other.

The five survivors of the challenge settings (`ba8324a9` L911, L966 ×4;
`f5894b17` L971, L1048 ×4):

- **Killed (4)**:
  - L971, `&&` as `||`. Read at `ba8324a9` as http-01 for a wildcard, not
    stated by the RFCs. But the mutant also offers http-01 for every name
    where only dns-01 is configured, and that is what kills it now.
  - L1048: `&&` as `||`, and the negations of its second and third term.
    Each refuses a name that the one type offered proves.
- **Equivalent (1)**: L1048, the negation of its first term
  (`identifier.IsWildcard && ...`). The check refuses a name only when
  neither type is offered, and that never happens: the PKI refuses a
  configuration that offers no challenge type (`ACMESettings`), and a
  wildcard without dns-01 is refused one line earlier (L1045).

Of the 377 mutants the compiler took at `f5894b17`, 266 were killed then
and 111 survived: one the gap still open, and the reading explains the
other 110.

### Pass 5: a certificate signed outside ACME

The last gap, L1481 (L1377 at `ba8324a9`), is about who may revoke a
certificate that has no names. ACME never signs one, because an order names
one identifier at least (RFC 8555, section 7.1.3). The CA that issues over
ACME signs others too, and the PKI's revocation over ACME takes every
certificate of its store. The server under test now has a hook for that:
`IACMEServerUnderTest.SignOutsideACMEAsync` has the PKI sign one, as its
operator would, under the same issuer, of the names given or of none.

Three tests in `RevocationTests`:

- `An_Account_That_Proved_Every_Name_Revokes_One_Signed_Outside_ACME`
  (MUST): a certificate of 127.0.0.1 is revoked by an account that proved
  127.0.0.1, though no account ordered it.
- `The_Key_Of_A_Certificate_Of_No_Names_Revokes_It` (MUST): its own key
  revokes it.
- `A_Certificate_Of_No_Names_Is_Revoked_By_No_Account` (an interpretation):
  neither an account that proved nothing nor one that proved 127.0.0.1
  revokes it; its key revokes it afterwards. Read as logic, section 7.6's
  *"an account that holds authorizations for all of the identifiers in the
  certificate"* is true of every account when the certificate has no
  identifiers. Read as the RFC means it, an account is authorized by what
  it proved, and of such a certificate it proved nothing. The test follows
  the second reading. So does the PKI, and with that the test is no finding
  either way.

Pass 5 of `api`, 2026-12-06, the same commit, plants the 64 survivors of
pass 1 against them (`api-f5894b17-pass5.tsv`): 8 killed, the 7 of pass 4
and L1481's `> 0` as `>= 0`, and no other.

Of the 377 mutants the compiler took at `f5894b17`, 267 were killed then
and 110 survived. None of them is a gap; the reading explains all of them.

### Pass 6 of `api`, pass 2 of `state`: a clock the bench moves

The server under test now goes by a clock of the bench:
`ACMEServerOptions.Clock`, a `System.TimeProvider`, which `PKIACMEServer`
hands to the PKI (its state, its store and its transparency log go by it).
The bench's `BenchClock` stands still unless a test moves it. RFC 8555
writes when an order and an authorization expire (sections 7.1.3 and 7.1.4,
*"The timestamp after which the server will consider this order
invalid"*), and section 7.1.6 says what happens then. Five tests in
`ExpiryTests`, each moving the clock to the second of an "expires" and to
the second after:

- `A_Pending_Order_Is_invalid_After_Its_expires_Not_At_It` (MUST).
- `A_Ready_Order_Is_invalid_After_Its_expires_And_Not_Finalized` (MUST):
  and finalized no more, orderNotReady (section 7.4).
- `A_Valid_Authorization_Is_expired_After_Its_expires_Not_At_It` (MUST):
  and a new order of its identifier gets one to prove anew.
- `The_Challenge_Of_An_Expired_Authorization_Proves_Nothing` (MUST).
- `A_Nonce_Of_Two_Days_Ago_Is_badNonce` (an interpretation: RFC 8555 sets
  no lifetime of a nonce, section 6.5). Its first version moved the clock
  and then fetched a new nonce. That issuance pruned the stale nonce
  before the server looked at it, and L545's `&&` as `||` survived pass 2.
  The test now sends the stale nonce with no issuance between the jump
  and the request, which kills that mutant (run again alone, the same
  day and commit).

Pass 2 of `state` (`state-f5894b17-pass2.tsv`, 44 survivors of pass 1) and
pass 6 of `api` (`api-f5894b17-pass6.tsv`, 64), 2026-12-06, the same
commit:

- **Killed in `state` (4)**: L295's `||` as `&&` and `>` as `>=`, when an
  order is invalid; L353's `>` as `>=`, when an authorization expires;
  L545's `&&` as `||`, a nonce good past its lifetime as long as it was
  never used.
- **Killed in `api` (9)**: the 8 of pass 5, and L1192's `&&` as `||`
  (L1101 at `ba8324a9`). With it, the challenge of an expired
  authorization still starts a validation and makes the authorization
  valid. It was read as "not stated by the RFCs" when no authorization
  could expire on the bench. Section 7.1.4 says what such an
  authorization is: invalid to the server.
- **Survive, and are read anew (10, all `state`)**:
  - **Equivalent (2)**:
    - L522, `Count > 0` as `>= 0`. The nonce just added is never older
      than its lifetime, so the pruning stops at it and never empties the
      queue.
    - L523's second `||` as `&&`. An unused nonce past its lifetime stays
      in memory until the limit of 100,000, but `TryUseNonce` refuses it
      by its age all the same. Nothing on the wire changes.
  - **Not stated by the RFCs (7)**:
    - L523's second `>` and L545's `<=` as `<`, a nonce of exactly an
      hour: the PKI's own lifetime, the boundary of a boundary the RFCs do
      not set.
    - L852, an authorization taken again by a new order only while it
      holds a day more. Section 7.1.3 leaves reuse to the server.
    - L868 and L873 ×3, when an order or an authorization that expired a
      day ago is forgotten, and then answered 404 rather than "invalid".
      The RFCs do not say how long a server keeps what expired.
  - **A limit of the PKI's own (1)**: L523's first `>`, the 100,000
    nonces kept at most.
- **Still not stated, in `api`**: L1252 (L1161 at `ba8324a9`), that an
  authorization holds 30 days once valid. The clock reaches it, but the
  RFCs set no lifetime, and the tests read the "expires" the server writes
  rather than expect one.

Of the 377 mutants the compiler took at `f5894b17`, 272 were killed then
and 105 survived. None of them is a gap; the reading explains all of them.

### Pass 3 of `state`: a restart, and a disk that fails

The bench now restarts the server under test on what it kept, at the same
URLs (`IACMEServerUnderTest.RestartAsync`), and can make the writing of
what it keeps fail for a while (`WritesFail`: a directory where the PKI
writes `accounts.json.tmp`, which fails on Windows and on Linux alike,
whoever the tests run as). RFC 8555, section 7.3.1: an account the server
answered 201 for is one it has registered, so a restart must not lose it.
A server that cannot keep a change may refuse it; it must not say it made
a change it then does not have. Seven tests in `RestartTests`:

- `An_Account_Is_Known_After_A_Restart` (MUST, section 7.3.1).
- `The_Account_Of_A_Certificate_Revokes_It_After_A_Restart` (MUST, section
  7.6, *"the account that issued the certificate"*).
- `An_Account_Answered_201_While_Writes_Fail_Is_Known_After_A_Restart`
  (MUST).
- `A_New_Account_Refused_While_Writes_Fail_Is_A_Problem_Document` (SHOULD,
  section 6.7).
- `An_Update_Answered_200_While_Writes_Fail_Is_Kept` (MUST, section 7.3.2).
- `A_Binding_Of_An_Account_Not_Kept_Opens_One_Later` (an interpretation:
  the RFC does not say a key of section 7.3.4 binds once; a key whose
  account was refused has bound none).
- `An_Account_Answered_201_On_An_Unreadable_State_Is_Known_After_A_Restart`
  (MUST; a fixture of its own, as the bench spoils the state file for
  good). The PKI refuses every write then, with serverInternal: *"Nothing
  of ACME is written while ..."*.

Pass 3 of `state` (`state-f5894b17-pass3.tsv`, the 44 survivors of pass 1
again), 2026-12-06, the same commit:

- **Killed (9)**: the 4 of pass 2, and 5 of persistence:
  - L629, `key is not null` as `is null`: the key of a binding stays bound
    to an account that was not kept, and opens none later.
  - L632, L658: `TryAdd` and `TryChange` say they kept an account or a
    change they could not write, and the server answers 201 and 200 for
    what is gone after a restart.
  - L922: the same while the state file could not be read on start.
  - L956: the same when writing the file fails.
- **Survive, and are read (4 of persistence)**:
  - L107, `agreedToTerms ?? false` as `true`: a file of the PKI's own
    without the field. The PKI always writes it, so no file of its own
    reaches this.
  - L709 and L739: a key of an external account binding made or taken
    away by the operator (its JSON API), not over ACME.
  - L797: `TryRecord` says it kept a certificate it could not write. The
    caller only logs a failed record, and the certificate has been issued
    either way: equivalent.

Of the 377 mutants the compiler took at `f5894b17`, 277 were killed then
and 100 survived.

### Pass 4 of `state`: requests at once

The bench now sends requests at once: 16 newAccount requests in a round,
over connections opened before, each with a nonce of its own, signed
before the first is sent, let go together (`ConcurrencyTests`). The
window of a race in the PKI is a few microseconds, between looking whether
a key has an account and opening one; plain requests met it in one round
of about fifty. Each request therefore carries an external account binding
(section 7.3.4) whose payload, the account key's JWK, has white space in
it: as good a JWK as without, but one the server takes a while to read
between looking and opening. With 256 KB, nine rounds of ten meet the
race of one key; with 1 MB, one round of four or five meets the narrower
race of one binding's key. Three tests:

- `Requests_Of_One_Key_At_Once_Open_One_Account` (MUST, section 7.3.1):
  one 201, every other 2xx with its URL, and the key finds that account
  after them. 10 rounds.
- `Requests_Of_One_Key_At_Once_Are_Answered_200_But_The_First` (MUST,
  section 7.3.1): red on the PKI, and finding
  [S-21](FINDINGS.md#s-21). The PKI answers the requests that lost the
  race 401 *"This key has an account already."*, not 200 with the
  account's URL, as it answers the same request one after the other.
  `KnownIssue`.
- `A_Key_Of_A_Binding_Opens_As_Many_Accounts_At_Once_As_One_After_The_Other`
  (an interpretation of section 7.3.4): the test asks the server first,
  one after the other, whether a binding's key opens a second account,
  and then holds it to its answer for 16 keys at once. 20 rounds.

Pass 4 of `state` (`state-f5894b17-pass4.tsv`, the 44 survivors of pass 1
again), 2026-12-06, the same commit:

- **Killed (12)**: the 9 of pass 3, and 3 of the 7 races:
  - L598, `return false` as `return true` where a key has an account
    already: `TryAdd` says it opened a second account of the key, and the
    server answers 201 twice.
  - L613, L615: the same for the key of a binding that opened an account
    already: `Taken` false gives 500 instead of the 401 of one after the
    other, and `return true` opens a second account.
- **Survive, and are read (4 of the races)**:
  - L590, `Taken = false` as `true`: every refusal of `TryAdd` counts as
    a race, and a write that fails is answered 401 rather than 500. The
    RFCs do not say which status a server that cannot write answers; the
    test of section 6.7 asks for a problem document, and gets one.
  - L596, `Taken = true` as `false` where a key has an account already:
    500 instead of 401. Both are S-21, and only its `KnownIssue` test,
    which the judge leaves out, sees the difference. Behind S-21. S-21 is
    fixed by PKI `4cdc1d0`, and its test is in the judge since: at
    `4cdc1d08`, L596 planted by hand is killed by it (the PKI answers 500
    where it should answer 200). Not swept again.
  - L606, L608: the key of a binding taken away by the operator between
    the server's check and `TryAdd` (its JSON API, `DELETE
    /api/v1/pki/acme/eab/{kid}`), not over ACME.

Of the 377 mutants the compiler took at `f5894b17`, 280 were killed then
and 97 survived.

### Pass 2 of `validator`: HTTPS behind a redirect

The bench's challenge host now answers over TLS as well
(`ScriptedChallengeHost.ServeTLS`), on a port of its own, with a
certificate a test makes and nobody trusts. RFC 8555, section 8.3: *"The
server SHOULD follow redirects"* - of HTTPS it says nothing. Let's Encrypt
follows a redirect to HTTPS and does not validate the certificate there,
as http-01 is there to bootstrap one; the PKI does the same. One test of
three cases, an interpretation after Let's Encrypt:
`A_Redirect_To_HTTPS_Is_Followed_Whatever_Its_Certificate`, of a
certificate self-signed, expired, and of another name.

Pass 2 of `validator` (`validator-f5894b17-pass2.tsv`, the 5 survivors of
pass 1 at `f5894b17` again), 2026-12-07, the same commit:

- **Killed (1)**: L91, `RemoteCertificateValidationCallback` answering
  `false`: the validator refuses every certificate of HTTPS, and a name
  whose web server redirects to HTTPS is never proven.
- **Survive (4)**: L88, L89 and L189, equivalent on the bench (L186 of
  `ba8324a9`); L105, not stated by the RFCs (L102 there).

Of the 377 mutants the compiler took at `f5894b17`, 281 are killed now and
96 survive. None of them is a gap; the reading explains all of them. At
PKI `4cdc1d08`, where S-21 is fixed, L596 of `state` is killed as well, by
hand (pass 4 of `state`).

## The operator's side, at `eb99742b`

What no ACME client reaches, and the suite therefore never could: below
`v1/pki/acme` of the PKI's JSON API, the settings of ACME, its accounts and
the keys of external account bindings. At `ba8324a9` all of it survived, 33
mutants of `api` and the 3 of `state` behind `DELETE .../eab/{kid}`, the
checks of who may among them - no gap of this suite, but of the PKI's own
tests ([The blocks](#the-blocks)). The block `operator`, 2026-12-11, PKI
`eb99742b`, plants the lines of `api` from `GetACME` to `ACMEDirectory`
(L237-L483) and `TryRemoveExternalAccountKey` of `state` (L722-L749), 37
mutants, and its judge is the PKI's own `ACMETests`
(`operator-eb99742b*.tsv`):

| Pass | The judge | Planted | Killed | Survive |
|---|---|---|---|---|
| 1 | the PKI's tests as they were, 21 | 37 | 10 | 27 |
| 2 | with 4 tests written for the survivors, 25 | 27 | 23 | 4 |
| 3 | with a fifth, 26 | 4 | 1 | 3 |

The tests, in the region "The operator's JSON API of ACME" of the PKI's
`ACMETests`, PKI `4ebb33e`:

- `NobodySignedIn_SeesOrChangesNothingOfACME`: each of the seven routes 401
  to nobody signed in, and nothing changed. Kills each negation of a check
  of who may (L246, L342, L373, L466).
- `AChangeOfACMEFromAnotherSite_IsRefused_ARead_IsNot`: with
  `Sec-Fetch-Site: cross-site`, the four changes 403 and nothing changed,
  the three reads 200, credentials of the administrator either way. Kills
  each `true` and `false` of "state-changing" (L246, L266, L342, L373, L404,
  L425, L466).
- `AnAccountOfACME_IsListed_AndDeactivatedByTheAdministrator`: valid
  accounts counted and a deactivated one not (L313), an account of no such
  id 404 (L378), one deactivated already 409 (L381), the deactivation done
  (L384); the operator and a registrar refused, and the account's key signs
  nothing any more.
- `AKeyOfABinding_IsMadeListedAndTakenAway_ByWhoMaySign`: a key made without
  a body (L430), a description that is no text 400 (L439), one that is
  kept (L442), the keys not bound counted (L314); taken away 204, a kid of
  no key 404, and taken away once (L469, L730, L735, L739), and no account
  opened with it afterwards.
- `WhatTheOperatorChangesOfACME_IsWritten_OrNotDone`: a state file that can
  not be written - the directory `accounts.json.tmp`, as the suite's
  `WritesFail` - and each change 500 with nothing changed, done once it can
  be written again. Kills L742.

The three left are equivalent: L326 and L328, the text of a log line of
`DescribeACME` alone, and L724, `[NotNullWhen(false)]` as
`[NotNullWhen(true)]`, which the compiler's analysis of null reads and
nothing that runs. No finding: every refusal the tests ask for, the PKI
gives.

The sweep had a flaw of its own, found here: the mirror copied with the
time of the file copied, so a test edited before the mirror's last build
looked older than its outputs, and was not compiled anew. The first run of
pass 2 ran 21 tests in its baseline and 25 for the mutants of `state`, and
was thrown away; the mirror copies with the time of the copy now. Pass 1
was not touched by it: it ran 21 tests throughout.

## Again at Hermod `b58ad647`

Phase M moved the server into Hermod (PLAN.md, §7.1): the files below are
`libs/Hermod/Hermod/ACME/Server/`, and the PKI hosts them with its CA
(`PKIACMEIssuer`), keeping the operator's JSON API
(`HTTPAPI/PKIHTTPAPI.ACME.cs`) alone. The blocks plant Hermod's files now,
their results named by Hermod's commit (`<block>-b58ad647*.tsv`):

| Block | Files | Judge |
|---|---|---|
| `jws` | `ACMEJWS.cs` | `PKIConformance.ACME.Server.Tests` |
| `state` | `ACMEState.cs` | `PKIConformance.ACME.Server.Tests` |
| `api` | `ACMEServer.cs`, `ACMENames.cs` | `PKIConformance.ACME.Server.Tests`, then `PKIConformance.ACME.Validation.Tests` |
| `validator` | `ACMEValidator.cs` | `PKIConformance.ACME.Validation.Tests` |
| `operator` | the PKI's `PKIHTTPAPI.ACME.cs`, and of `ACMEState.cs` what the operator's API alone calls | the PKI's `ACMETests` |

Each judge runs its tests against both servers, the PKI's and Hermod's
own with the bench's CA (`ServersUnderTest.All`): a mutant of Hermod's is
planted in both at once.

Pass 1, 2026-12-12, Windows 11, Hermod `b58ad647`:

| Block | Mutants | Killed | Timed out | Not viable | Survived | At `f5894b17`, last pass |
|---|---|---|---|---|---|---|
| `jws` | 66 | 59 | 0 | 0 | 7 | 5 of 58 |
| `validator` | 64 | 48 | 0 | 3 | 13 | 4 of 15 |
| `state` | 90 | 51 | 1 | 1 | 37 | 40 of 77 |
| `api` | 246 | 175 | 5 | 17 | 49 | 62 of 242 |
| **all** | **466** | **333** | **6** | **21** | **106** | |

`validator` has four times the mutants of before: the HTTP client of
http-01, its redirects and its TLS, and the lookups of CAA are Hermod's
code within the file now, where the PKI called Hermod's before. The
survivors, read one by one:

| Kind | `jws` | `validator` | `state` | `api` | All |
|---|---|---|---|---|---|
| Equivalent: no behaviour changes, or only a log line, the text of a problem, an annotation | 6 | 7 | 14 | 26 | 53 |
| Not stated by the RFCs, or a limit of the server's own | | 4 | 10 | 13 | 27 |
| The operator's side, persistence, a race | | | 12 | | 12 |
| Seen by the validation tests alone, which were no judge of `api` | | | | 9 | 9 |
| **Gap, closed by a test** | **1** | **2** | **1** | **1** | **5** |
| **Survived** | **7** | **13** | **37** | **49** | **106** |

- **`jws`**:
  - **Equivalent (6)**: L180, a region name; L357 and L486, defaults no
    caller reaches; L495, a catch no input reaches; L725 (L619 before);
    L519, `JWKOf` of an Ed25519 key, `==` as `!=`: neither CA of the bench
    signs an Ed25519 key (.NET has none), so a CSR of one is badCSR either
    way.
  - **Gap, closed**: L346, the length of an EdDSA signature (RFC 8037
    §3.1, RFC 8032 §5.1.7: 64 octets); `return false` as `return true`
    took a signature of any other length for a good one, and no test had
    sent one. Test: `An_Ed25519_Signature_Not_Of_64_Octets_Opens_No_Account`,
    a signature one octet short and one octet long.
- **`validator`**:
  - **Equivalent (7)**: L134 `UseProxy` and L135 `UseCookies` (no proxy
    and no cookie on the bench), L219 `NoDelay`, L326 the read loop, L585
    `leaveInnerStreamOpen`; L466 ×2, the filter of a catch for a time-out
    of its own: the bench's DNSClient gives up after 2 s, long before the
    validator's 15 s, and with a TimeoutException, which the filter does
    not take either way.
  - **Not stated (3)**: L157 and L168, `ForceUpdate` of the lookups of TXT
    and CAA (L105 at `f5894b17`); L382, a Location on an answer that is no
    redirect, `||` as `&&`.
  - **A limit of its own (1)**: L377, `MaxHTTP01Redirects` by one.
  - **Gaps, closed (2)**:
    - L392, a redirect to HTTPS on another port than 443: refused for
      HTTP, never tried for HTTPS (RFC 8555 §8.3, §10.2). Test:
      `A_Redirect_To_HTTPS_On_Another_Port_Is_Not_Followed`.
    - L479, the issuer-critical flag, `&&` as `||`: a property critical
      and known, or unknown and not critical, then forbade the
      certificate, and no test had either (RFC 8659 §4.1). Test:
      `A_Property_Not_Both_Critical_And_Unknown_Allows_The_Certificate`.
- **`state`**:
  - **Equivalent (14)**: eight `[NotNullWhen]` (L587, L647, L674, L714,
    L715, L749, L813, L982); the pruning of nonces, L525 and L526's `||`;
    a failed record of a certificate, only logged (L822, L825); the
    pruning of the rate limit's memory, L942 ×2.
  - **Not stated (7)**: a nonce of exactly an hour (L526's second `>`,
    L548); the cleanup of what expired a day ago (L880, L896, L901 ×3).
  - **Limits of its own (3)**: L526's first `>`, 100,000 nonces; L970 ×2,
    300 pending orders.
  - **Persistence (1)**: L107, `agreedToTerms` of an account read, which
    nothing asks of after a restart. **A race (1)**: L593, `Taken = false`,
    as at `f5894b17`.
  - **The operator's side (10)**: L609 and L611, a binding's key taken
    away meanwhile; L680 and L683, `TryDeactivate`; L737,
    `TryNewExternalAccountKey`; L755, L760, L764, L767,
    `TryRemoveExternalAccountKey`; L786, `IssuedFor`, which the server
    calls no more. Planted again by `operator`, below.
  - **Gap, closed**: L948, `>=` as `>`: a new order at the second its
    Retry-After names was refused again, with a Retry-After of nothing.
    Test: `A_New_Order_At_Its_Retry_After_Is_Taken`, the first order a
    second before the others - with all of them at one second, L942
    forgets the account first, and L948 is never asked.
- **`api`**:
  - **Equivalent (26)**: L269, the route has both parameters always; L317
    `IdOfACME`; L797 (L861 before); L955, the first term's negation; the
    text of a log line or a problem, L579, L747, L1174, L1269, L1364,
    L1530, L1808, L1989; L1433, an empty element of the list of Links,
    which RFC 9110 §5.6.1 has recipients accept; L1514, `<= Int32.MaxValue`
    as before. Of `ACMENames.cs`, 12: L46, L52, L57, L59, L64 ×5, L65, L67,
    no caller's name reaches them (addresses, `@` and `://` are refused
    before, by the callers and by the settings); L107, `Format(true)`, as
    the split takes `\n` and `,` alike.
  - **Not stated (10)**: L357, `"profiles": {}`; L798, the type that sums
    up subproblems; L1168, an authorization's lifetime; the commonName,
    L1350, L1352 ×2, L1353; L1414 ×2, a guessed `alternate/{n}` answered
    500 rather than 404; `ACMENames.cs` L70, a name of exactly 253
    characters.
  - **Limits of its own (3)**: L551 (ten contacts), L763 (100
    identifiers), L843 (300 pending orders).
  - **Seen by the validation tests alone (9)**: L881, tls-alpn-01 offered
    for a wildcard; L1206 ×2, L1215, L1218, L1220, L1230 ×3, the CAA check
    at the finalization. The judge of `api` was the server tests alone,
    which neither offer tls-alpn-01 nor publish CAA: so `api` has two
    judges now, the server tests first, and the validation tests for a
    mutant they let live.
  - **Gap, closed**: L1420, `!=` as `==`: an alternate chain named itself
    among the alternates (RFC 8555 §7.4.2). Test:
    `An_Alternate_Chain_Names_Not_Itself_As_Alternate`.

Pass 2, 2026-12-12 and 13, the same commit, against the tests written for
the gaps:

| Block | Survivors of pass 1 | Killed now | Survive |
|---|---|---|---|
| `jws` | 7 | 1 | 6 |
| `validator` | 13 | 2 | 11 |
| `state` | 37 | 1 | 36 |
| `api` | 49 | 4 | 45 |
| **all** | **106** | **8** | **98** |

The 5 gaps are closed: each new test kills the mutant it was written for,
and no other survivor fell to them. The other 3 killed are of the 9 that
the validation tests alone see, now that they judge `api` as well: L881
(tls-alpn-01 for a wildcard), L1206's `==` and L1215 (the CAA check at the
finalization). The other 6 of them, read:

- **Equivalent (1)**: L1230's `||`, as the order was ready a moment before,
  and a ready order has no certificate yet.
- **Not stated (5)**: L1206's `||`, which of two refusals a finalization of
  an order not ready gets where CAA forbids its names, orderNotReady or
  caa; L1218 and L1220, the problem that sums up several, as L798; L1230's
  `!=` and `is not null`, whether a refusal by CAA at the finalization is
  kept as the order's `error`, which RFC 8555 §7.1.3 makes optional.

Of the 445 mutants the compiler took at `b58ad647`, 347 are killed and 98
survive; no gap is open, and the reading explains every one of the 98.

Two runs of pass 2 went wrong, and were run again. At midnight into the
13th the server tests turned red against both servers, on the clean code
as well: finding S-23 (FINDINGS.md), dates of the state file read by the
culture of the process. The two mutants of `state` planted after midnight
(L970's `!=`, L982) were "killed" by it, and `api` refused to start, its
baseline red. And the test of L948 had all its orders at one second, where
L942 forgets the account before L948 is asked, so L948 survived it. These
three of `state`, with the test of L948 corrected, and `api` ran again under
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`, in which the baselines are the
same 746 and 125 tests, 7 and none skipped, and all green: L948 is killed,
L970 and L982 survive.

### `operator` at PKI `6933ca99`

The block's span of `ACMEState.cs` now begins at `TryDeactivate`, the
seam Hermod #484 made for the operator, and so takes `TryDeactivate` and
`TryNewExternalAccountKey` as well (`operator-6933ca99.tsv`). Of 44
mutants, 36 killed and 8 survive: the 3 of `eb99742b`, at their new lines
(L209 and L211 of `PKIHTTPAPI.ACME.cs`, the log line of `DescribeACME`;
L749, `[NotNullWhen]`), three more `[NotNullWhen]` (L674, L714, L715), and:

- L683, `TryDeactivate` of an account deactivated already, `false` as
  `true`: the API asks the account's status first and answers 409
  (`PKIHTTPAPI.ACME.cs:264`); only two deactivations at once reach it.
- L737, `TryNewExternalAccountKey` when the file cannot be written, `false`
  as `true` with no key: the API then fails on the key, which is 500 as
  well, and nothing is kept either way.

Of the 10 of the operator's side among `state`'s survivors, the PKI's tests
kill 5 (L680; L755, L760, L764, L767, in the span since `eb99742b`); L683
and L737 are the two above; L609, L611 and L786 lie outside the span, read
above.

## The blocks

### `jws` - `Enrollment/ACMEJWS.cs`

The JWS of every request, its signature, its key and its URL. 36 of 45
mutants were killed: this is the block the suite guards best. Of the 9
survivors:

- **Equivalent (6)**:
  - L141: `IsPostAsGet` is unused by the server; the API looks at the
    payload itself.
  - L170: `#region ... = false`, a region name, which the operator read as
    code.
  - L313, L430, L439: a `return false` that cannot be reached after
    `Check` and `Parse` refused the input.
  - L531: a coordinate of the wrong length is refused by the next check
    either way.
- **Gaps, closed (3)**:
  - L485: no CSR of an RSA key had ever been finalized. The server's check of
    whether a CSR's key is an account's was never walked for RSA. Test:
    `A_CSR_Of_An_RSA_Key_Is_Signed`.
  - L557: an RSA `jwk` with an empty modulus. Test:
    `An_RSA_jwk_Of_An_Empty_Modulus_Is_badPublicKey`.
  - L559: the upper bound of 8192 bits. Test:
    `An_RSA_Key_Of_8192_Bits_Opens_An_Account` (category Slow).

### `validator` - `Enrollment/ACMEValidator.cs`

How the server looks at a challenge: http-01 against the bench's challenge
host, dns-01 against nothing (V-1). 7 of 15 killed. Of the 8 survivors:

- **Behind V-1 (3)**: L102, L238 and L241 are dns-01's lookup and its
  comparison, which no dns-01 ever reaches while `_acme-challenge` is no host
  name to Hermod (FINDINGS.md, V-1). They become reachable with V-1's fix.
- **Equivalent on the bench (3)**:
  - L88 `UseProxy`, L89 `UseCookies`: the bench has no proxy and sets no
    cookies.
  - L186: `<` turned into `<=` in the read loop, which ends at the limit
    either way.
- **Gap, closed (1)**: L145, the timeout of a host that never answers.
  `A_Host_That_Never_Answers_Is_No_Proof` passed for any refusal; it now
  asserts the error type `connection` too.
- **Needs a bench the suite does not have (1)**: L91, the certificate of an
  HTTPS host that a redirect leads to. The PKI follows such a redirect and
  takes any certificate there, as Let's Encrypt does: http-01 is there to
  bootstrap a valid certificate, and it may meet a self-signed or expired one
  on the way. The bench's challenge host speaks no TLS. Closing this needs a
  TLS listener with a certificate nobody trusts on the challenge host. At
  `f5894b17` the host has one, which kills it (pass 2 of `validator`).

### `state` - `Enrollment/ACMEState.cs`

What the server keeps: accounts, orders, authorizations, nonces, the keys of
external account bindings, and the file they are saved to. 29 of 74 were
killed (28, plus one timed out). Of the 44 survivors, none is a gap in what
the suite claims to test:

- **Equivalent (9)**:
  - Seven `[NotNullWhen]` attributes (L574, L634, L676, L677, L711, L761,
    L890): nullable annotations, which the runtime does not read.
  - L748 `IssuedFor`: it counts an account's certificates for the
    operator's list. The ACME code that relies on it, `replaces`, is tested
    only by the KnownIssue tests of S-10 and S-11, which the judge leaves
    out.
  - L770: a failed record of an issued certificate is only logged.
- **Outside the suite's reach (33)**:
  - **Time (14)**: when orders and authorizations expire (L285 ×2, L343),
    how long a nonce lives and when old ones are pruned (L512, L513 ×3,
    L535 ×2), and the cleanup of what expired a day ago (L828, L844, L849 ×3).
    The suite ran against a real clock then. At `f5894b17` the bench moves
    the server's clock, which kills 4 of them; the other 10 are read anew
    there (pass 2 of `state`).
  - **Persistence (9)**: the state file read on start (L101) and what happens
    when writing it fails (L619, L622, L648, L699, L729, L773, L898, L932).
    The suite never restarted a server, and never made its disk fail. At
    `f5894b17` the bench does both, which kills 5 of them; the other 4
    are read there (pass 3 of `state`).
  - **Races (7)**: `TryAdd` asks again under its lock whether a key or a
    binding was taken meanwhile (L580–L605). Only two requests that arrive
    together reach this. At `f5894b17` the bench sends requests at once,
    which kills 3 of them and shows finding S-21; the other 4 are read
    there (pass 4 of `state`).
  - **The operator removing a binding's key (3)**: L717, L722, L726, used
    only by `DELETE /api/v1/pki/acme/eab/{kid}`.
- **A limit of the PKI's own (2)**: L878, how many orders of an account are
  pending, for the limit of 300. The suite does not place 300 orders.

### `api` - `HTTPAPI/PKIHTTPAPI.ACME.cs`

Every resource of ACME, and the operator's JSON API beside it. 146 of 228
killed (141, plus 5 timed out); 13 were refused by the compiler. Of the 69
survivors:

- **The operator's JSON API (33)**: L202–L421, all of it.
  `GET/PUT /api/v1/pki/acme`, `GET /api/v1/pki/acme/accounts`,
  `DELETE .../accounts/{id}` and `GET/POST/DELETE /api/v1/pki/acme/eab` speak
  the PKI's own API, not ACME. The bench configures the PKI in-process.
  Every one of these 33 mutants survived, including the ones that take away
  an authorization check (L222, L325, L377, L418). That is no finding of
  this suite. It was a ToDo for the PKI's own tests, done in PKI `4ebb33e`
  ([The operator's side](#the-operators-side-at-eb99742b)).
- **Equivalent (9)**:
  - L186: `IdOfACME`'s `> 0` as `>= 0`. Every route that calls it has an
    `{id}`.
  - L861: `> 1` as `>= 1`, after one problem was thrown already.
  - The text of a problem or a log line only: L651, L819, L1167, L1197,
    L1280, L1415, L1681.
- **The commonName of a certificate (5)**: L1265, L1267 ×3 and L1268. The
  server uses the CSR's commonName if it has 64 characters at most (RFC
  5280's upper bound). Otherwise it takes the first ordered name that is no
  wildcard and has 64 characters at most. The bench proves addresses only
  (`ACMEServerFixture`), and no address has more than 39 characters:
  - **behind V-1 (2)**: the negation of L1267, and L1268, pick among
    wildcards, and no wildcard can be proven while dns-01 does not validate;
  - **needs a bench (3)**: L1265, and L1267's `||` and `<`, differ only for a
    name of 64 characters or more, which needs DNS names the bench can
    prove.
- **Needs a bench with another configuration (4)**: L966 ×4. A name is
  refused when neither http-01 nor dns-01 is offered, and the bench always
  offered both. At `f5894b17`, 3 of them are killed: see pass 4.
- **Not stated by the RFCs (6)**:
  - L460: an empty `"profiles": {}` in the directory when there are none.
  - L862: the type of a problem that sums up several.
  - L911: http-01 offered for a wildcard. RFC 8555 does not forbid it; the
    CA/Browser Forum's Baseline Requirements (3.2.2.4.19) do. At
    `f5894b17` killed all the same, by what else it changes: see pass 4.
  - L1101: whether a response to a challenge that is no longer pending
    starts another validation. At `f5894b17` (L1192) killed by the clock:
    see pass 6.
  - L1161: how long a valid authorization holds. Still so at `f5894b17`
    (L1252), with the clock.
  - L1499: a serial named in ARI without its leading zero, which the server
    accepts as a courtesy.
- **Limits of the PKI's own (3)**: L623 (ten contacts), L830 (100
  identifiers) and L893 (300 pending orders). These are boundaries the RFCs
  do not set.
- **Gaps, closed (8)**:
  - L634, L635 ×2, the checks of a `mailto:` address: three new cases of
    `A_mailto_That_Is_No_Single_Address_Is_invalidContact`:
    - `mailto:@example.org`, no local part;
    - `mailto:admin@`, nothing after the @;
    - `mailto:admin@example.org,`, a comma and no second address.
  - L800, an order that asks for `notBefore` or `notAfter` alone: Hermod
    refuses both together, and a server that refused only that pair passed.
    Test: `An_Order_Of_A_Validity_Is_Refused_Or_Signed_So`. It accepts a
    refusal (a problem document), or a certificate that holds as asked.
  - L1239, the commonName of a CSR: no CSR of the suite had one.
    `A_CSR_Whose_commonName_Is_Not_Of_The_Order_Is_badCSR` sends one CSR with
    a name and one with an address that the order does not have.
  - L1507, ARI looked up by its serial alone.
    `The_Serial_Of_A_Certificate_Under_Another_keyIdentifier_Is_404`.
  - L1647, the account object's `termsOfServiceAgreed`: no test looked at
    it, and a server that said `false` of an account that agreed passed. Now
    `A_New_Account_That_Agrees_Is_Opened` and
    `An_Update_Of_termsOfServiceAgreed_Is_Ignored` check it.
  - L1676, the `error` of an order: one appeared on an order where nothing
    had failed. `A_New_Order_Is_201_With_Its_URL_And_Its_Object` asserts
    none.
- **Gap, open (1)**, closed at `f5894b17` (pass 5): L1377. An account that proved every name of a
  certificate may revoke it, and the server asks for at least one name.
  Without that check, a certificate of no names could be revoked by any
  account, because "all names proven" is true of an empty list. The PKI
  signs no certificate without names over ACME. To test this, the bench needs
  to have the PKI sign one outside ACME (`PKIACMEServer` would need a hook
  for it).

## What would close the rest

- **V-1's fix**: has made 5 survivors reachable (L102, L238, L241 in
  `validator`, and the wildcard branches of L1267/L1268 in `api`). At
  `f5894b17`, L238 and L241 are killed. L102 is not stated by the RFCs.
- **DNS names the bench can prove**: built at `f5894b17` (pass 3). Of the
  5 commonName survivors, one was a gap, now closed; the other 4 are not
  stated by the RFCs.
- **A second configuration of the server under test**: built at
  `f5894b17` (pass 4). Of the 5 survivors of the challenge settings, 4 are
  killed; the fifth is equivalent, as no configuration offers no type.
- **A clock the bench can move**: built at `f5894b17` (pass 6 of `api`,
  pass 2 of `state`), a `TimeProvider` the server under test is given. Of
  the 14 time survivors of `state`, 4 are killed, and L1192 of `api`
  (L1101 at `ba8324a9`); the rest are equivalent, limits of the PKI's own
  or not stated by the RFCs, as is L1252 (L1161).
- **A restart of the server under test**, and a state file the bench can
  make unwritable: built at `f5894b17` (pass 3 of `state`). Of the 9
  persistence survivors, 5 are killed; the rest are equivalent, the
  operator's side, or a file the PKI never writes.
- **Requests at once**: built at `f5894b17` (pass 4 of `state`). Of the 7
  race survivors, 3 are killed; the rest are behind S-21, the operator's
  side, or not stated by the RFCs. S-21's fix, PKI `4cdc1d0`, makes L596
  reachable, and it is killed there by hand.
- **A TLS listener on the challenge host**: built at `f5894b17` (pass 2 of
  `validator`); L91 is killed.
- **A certificate signed outside ACME**: built at `f5894b17` (pass 5);
  L1377 of `api` (L1481 there) is killed.
- **The PKI's own tests** of its operator API: written in PKI `4ebb33e`
  ([The operator's side](#the-operators-side-at-eb99742b)). Of the 37
  mutants of those lines at `eb99742b`, the checks of who may among them,
  34 are killed; the other 3 are equivalent.
