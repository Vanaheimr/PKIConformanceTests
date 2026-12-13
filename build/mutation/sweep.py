# -*- coding: utf-8 -*-
"""The mutation sweep of the ACME server: what the suite would notice.

The server is Hermod's since Phase M (PLAN.md, section 7.1) - the PKI hosts it
as its issuer - and its blocks are Hermod's files; the operator's JSON API of
ACME is the PKI's still. A block's results are named by the commit of the
repository of its first file.

One mutant at a time (genmut.py) is planted into a file of the server, the block's
judge - the cheapest test project that exercises it, or two, where one does not
see it all - is built and run, and the verdict recorded: KILLED where a test
failed, SURVIVED where none did. A
survivor is a line nothing in the suite is watching - or a mutation that
changes nothing (an equivalent mutant), which only reading it tells apart.
MUTATION.md has what the sweeps found.

    python build/mutation/sweep.py jws
    python build/mutation/sweep.py api 40          stop after 40 mutants
    python build/mutation/sweep.py jws --survivors pass 2: the survivors of pass 1
                                                   again, against the tests since
    python build/mutation/sweep.py operator        the PKI's operator API, judged
                                                   by the PKI's own tests

Pass 2 is how a gap is closed: a test written for a survivor, and the
survivor planted again - killed now, or still a gap.

The harness of DNSConformanceTests' sweep_folder.py, with its lessons kept:
a guard that the assembly the judge loads was rebuilt, a build that failed
without a compiler error stops the sweep instead of being recorded as the
mutant's, a test run that hangs is killed with its tree, results are appended
as they come and a rerun skips what is recorded. One thing is new: the sweep
runs in a mirror of the repository (PKICONFORMANCE_MUTATION_TREE, by default
in the temporary directory), synced before it starts, so that the checkout
stays usable for the hours a block takes and no mutant is ever left in
libs/PKI or libs/Hermod.

The judge's fuzzer runs 20 requests per case instead of 200
(PKICONFORMANCE_FUZZ_ITERATIONS): seeded as ever, cheaper per mutant.
"""

import filecmp
import io
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import genmut

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TREE = os.environ.get("PKICONFORMANCE_MUTATION_TREE") or os.path.join(tempfile.gettempdir(), "pkiconformance-mutation-tree")

# Every block of the ACME server's code, and its judge. Up to PKI `6933ca99`
# the first four were the PKI's files of the same names - Enrollment/ACMEJWS.cs,
# Enrollment/ACMEState.cs, Enrollment/ACMEValidator.cs, and the resources of
# ACME in HTTPAPI/PKIHTTPAPI.ACME.cs - moved into Hermod as they were.
BLOCKS = {
    "jws":       dict(files=[r"libs\Hermod\Hermod\ACME\Server\ACMEJWS.cs"],       judge="Server"),
    # The checks of CAA at the finalization and the challenges a server offers
    # beside http-01 and dns-01 are seen by the validation tests alone: a
    # mutant of the API is killed by either judge.
    "api":       dict(files=[r"libs\Hermod\Hermod\ACME\Server\ACMEServer.cs",
                             r"libs\Hermod\Hermod\ACME\Server\ACMENames.cs"],     judge=[ "Server", "Validation" ]),
    "state":     dict(files=[r"libs\Hermod\Hermod\ACME\Server\ACMEState.cs"],     judge="Server"),
    "validator": dict(files=[r"libs\Hermod\Hermod\ACME\Server\ACMEValidator.cs"], judge="Validation"),

    # What no ACME client reaches: the operator's JSON API beside ACME, and
    # what of the state it alone calls - an account deactivated, the key of a
    # binding made or taken away. Only the lines between each file's two
    # markers are planted, and the judge is the PKI's own tests of ACME - the
    # suite configures the PKI in-process, and never speaks this API.
    "operator":  dict(files=[r"libs\PKI\PKI\HTTPAPI\PKIHTTPAPI.ACME.cs", r"libs\Hermod\Hermod\ACME\Server\ACMEState.cs"],
                      spans={ "PKIHTTPAPI.ACME.cs": ("#region (private) The JSON API: GetACME(Request)", None),
                              "ACMEState.cs":       ("public Boolean TryDeactivate(",                    "#region Issued certificates") },
                      judge="PKI",
                      filter="FullyQualifiedName~.ACMETests."),
}

SKIPPED_DIRECTORIES = { ".git", "bin", "obj", "artifacts", "node_modules", "TestResults", ".vs" }

ENVIRONMENT = dict(os.environ,
                   DOTNET_CLI_UI_LANGUAGE        = "en",
                   VSLANG                        = "1033",
                   DOTNET_NOLOGO                 = "1",
                   PKICONFORMANCE_FUZZ_ITERATIONS = "20")

# "Total tests: 241", and "Failed: 2" only where some failed.
FAILED         = re.compile(r"^\s*Failed:\s*(\d+)", re.MULTILINE)
TOTAL          = re.compile(r"Total tests:\s*(\d+)")
FAILED_TEST    = re.compile(r"^\s*Failed (.+?) \[", re.MULTILINE)
COMPILER_ERROR = re.compile(r": error CS[0-9]+", re.IGNORECASE)
TIMED_OUT      = -9
TIMEOUT        = object()

# -nodeReuse:false: MSBuild's reusable nodes outlive the build and keep handles
# on what they wrote; a sweep runs hundreds of builds of the same outputs.
BUILD_FLAGS    = [ "-v", "q", "--nologo", "-nodeReuse:false" ]
TEST_FILTER    = [ "--filter", "TestCategory!=KnownIssue&TestCategory!=ToDo" ]


#region Mirror

def sync_mirror():
    """The repository's sources into the mirror - files that differ copied,
    files gone taken away - leaving the mirror's build outputs alone."""

    copied = 0

    for directory, subdirectories, files in os.walk(REPO):

        subdirectories[:] = [ d for d in subdirectories if d not in SKIPPED_DIRECTORIES ]
        relative = os.path.relpath(directory, REPO)
        target   = os.path.join(TREE, relative)
        os.makedirs(target, exist_ok=True)

        for name in files:
            if name == ".git":
                continue
            source      = os.path.join(directory, name)
            destination = os.path.join(target, name)
            if not os.path.exists(destination) or not filecmp.cmp(source, destination, shallow=False):
                # Not copy2: a file copied keeps no time of its own, or one
                # edited before the mirror's last build would look older
                # than its outputs, and MSBuild would build nothing anew.
                shutil.copy(source, destination)
                copied += 1

    for directory, subdirectories, files in os.walk(TREE):
        subdirectories[:] = [ d for d in subdirectories if d not in SKIPPED_DIRECTORIES ]
        relative = os.path.relpath(directory, TREE)
        for name in files:
            if not os.path.exists(os.path.join(REPO, relative, name)):
                os.remove(os.path.join(directory, name))

    return copied

#endregion

#region Processes

def kill_tree(pid):
    """Windows does not take a process's children down with it, and dotnet test
    leaves a testhost behind holding the pipe."""
    if os.name == "nt":
        subprocess.run([ "taskkill", "/T", "/F", "/PID", str(pid) ], capture_output=True)
    else:
        os.killpg(os.getpgid(pid), signal.SIGKILL)


def run(command, timeout=1800):

    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               encoding="utf-8", errors="replace", env=ENVIRONMENT, cwd=TREE)
    try:
        out, err = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(command, process.returncode, out, err)
    except subprocess.TimeoutExpired:
        kill_tree(process.pid)
        try:
            out, err = process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        return subprocess.CompletedProcess(command, TIMED_OUT, out, err)


def tests(judge):
    """The judge's project directory: a test project of the suite's, or "PKI", the PKI's own."""
    if judge == "PKI":
        return os.path.join(TREE, "libs", "PKI", "PKITests")
    return os.path.join(TREE, "conformance", "PKIConformance.ACME.%s.Tests" % judge)


def project(judge):
    return os.path.join(tests(judge), os.path.basename(tests(judge)) + ".csproj")


def guard(judge, rel):
    """The assembly of the mutated file, as the judge loads it - which a
    mutant's build has to have rewritten: Hermod's for a file of Hermod (the
    PKI is not rebuilt when Hermod changes within a method), else the PKI's."""
    dll = "org.GraphDefined.Vanaheimr.Hermod.dll" if rel.startswith("libs/Hermod/") else "PKI.dll"
    return os.path.join(tests(judge), "bin", "Debug", "net11.0", dll)


def build(judge):
    return run([ "dotnet", "build", project(judge) ] + BUILD_FLAGS)


def test(judge, timeout=1800, only=None):
    """(failed, total, the first failed tests) - TIMEOUT, or None where there is no summary."""

    selected = TEST_FILTER if only is None else [ TEST_FILTER[0], "%s&(%s)" % (TEST_FILTER[1], only) ]

    result = run([ "dotnet", "test", project(judge), "--no-build", "--nologo", "--logger", "console;verbosity=normal" ] + selected,
                 timeout=timeout)

    if result.returncode == TIMED_OUT:
        return TIMEOUT

    out = result.stdout or ""
    failed, total = FAILED.search(out), TOTAL.search(out)

    return (int(failed.group(1)) if failed else 0, int(total.group(1)), FAILED_TEST.findall(out)[:3]) if total else None

#endregion

#region Files

def read(path):
    raw  = open(path, "rb").read()
    bom  = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig" if bom else "utf-8")
    return text, ("\r\n" if "\r\n" in text else "\n"), bom


def write(path, text, newline, bom):
    data = text.replace("\r\n", "\n").replace("\n", newline).encode("utf-8")
    open(path, "wb").write((b"\xef\xbb\xbf" if bom else b"") + data)

#endregion


def repo_of(file):
    """The repository below libs/ a file of a block is of: "PKI" or "Hermod"."""
    return file.replace("/", "\\").split("\\")[1]


def commit_of(repo):
    return subprocess.run([ "git", "-C", os.path.join(REPO, "libs", repo), "rev-parse", "--short=8", "HEAD" ],
                          capture_output=True, text=True).stdout.strip()


def is_clean(repo):
    """Whether the repository's code - libs/PKI/PKI, libs/Hermod/Hermod - is its
    commit's. Its own tests may differ: where they are the judge, a pass after
    the first is the tests written since."""
    return subprocess.run([ "git", "-C", os.path.join(REPO, "libs", repo), "status", "--porcelain", "--", repo ],
                          capture_output=True, text=True).stdout.strip() == ""


def span_of(path, markers):
    """The numbers of the lines between the two markers, the first one's line
    included - or from the first to the end of the file, where the second is None."""
    lines = read(path)[0].replace("\r\n", "\n").split("\n")
    start = next(n for n, line in enumerate(lines, start=1) if markers[0] in line)
    end   = len(lines) + 1 if markers[1] is None else \
            next(n for n, line in enumerate(lines, start=1) if n > start and markers[1] in line)
    return range(start, end)


def judge_mutant(rel, number, judges, baselines, timeouts, only):
    """The verdict of the mutant planted: (verdict, detail) of the first judge
    that kills it, or SURVIVED of them all - None where the compiler refuses
    it. Of two judges, the detail names which."""

    named = (lambda judge, text: "%s: %s" % (judge, text)) if len(judges) > 1 else (lambda judge, text: text)

    for judge in judges:

        before = os.path.getmtime(guard(judge, rel))
        built  = build(judge)

        if built.returncode != 0:
            if COMPILER_ERROR.search((built.stdout or "") + (built.stderr or "")) is None:
                sys.exit("a build failed without a compiler error: the machine, not the mutant. Stopped at %s:%d.\n%s"
                         % (rel, number, ((built.stdout or "") + (built.stderr or ""))[-3000:]))
            return None

        if os.path.getmtime(guard(judge, rel)) <= before:
            return ("STALE-BINARY", named(judge, "the assembly the judge loads was not rebuilt"))

        verdict, baseline = test(judge, timeouts[judge], only), baselines[judge]

        if verdict is TIMEOUT:
            return ("TIMED-OUT", named(judge, "the judge still ran after %d s" % timeouts[judge]))
        if verdict is None:
            return ("NO-SUMMARY", named(judge, "the judge said nothing countable"))
        if verdict[1] != baseline[1]:
            return ("KILLED", named(judge, "%d of %d tests ran - the judge broke" % (verdict[1], baseline[1])))
        if verdict[0] > 0:
            return ("KILLED", named(judge, "%d failed: %s" % (verdict[0], ", ".join(verdict[2]))))

    return ("SURVIVED", "")


def main():

    if len(sys.argv) < 2 or sys.argv[1] not in BLOCKS:
        sys.exit("usage: sweep.py <%s> [limit] [--survivors]" % "|".join(BLOCKS))

    name    = sys.argv[1]
    again   = "--survivors" in sys.argv[2:]
    numbers = [ argument for argument in sys.argv[2:] if argument.isdigit() ]
    limit   = int(numbers[0]) if numbers else 0
    block   = BLOCKS[name]
    judges  = block["judge"] if isinstance(block["judge"], list) else [ block["judge"] ]
    only    = block.get("filter")

    repos   = list(dict.fromkeys(repo_of(file) for file in block["files"]))

    for repo in repos:
        if not is_clean(repo):
            sys.exit("libs/%s has changes of its own: a sweep measures a commit, and this is none." % repo)

    commit  = commit_of(repos[0])
    first   = os.path.join(HERE, "results", "%s-%s.tsv" % (name, commit))
    results = first[:-len(".tsv")] + "-pass2.tsv" if again else first
    os.makedirs(os.path.dirname(results), exist_ok=True)

    # Pass 2 plants the survivors of pass 1 alone.
    survivors = set()
    if again:
        if not os.path.exists(first):
            sys.exit("no pass 1 of the block at this commit: " + first)
        for line in io.open(first, encoding="utf-8"):
            fields = line.rstrip("\n").split("\t")
            if len(fields) >= 6 and fields[3] == "SURVIVED":
                survivors.add((fields[0], fields[1], fields[2], fields[5]))

    print("block   %s (%s)" % (name, ", ".join(block["files"])))
    for repo in repos:
        print("%-7s %s" % (repo, commit_of(repo)))
    print("judge   %s%s" % (", ".join(os.path.basename(tests(judge)) for judge in judges), "" if only is None else " (%s)" % only))
    print("mirror  %s - %d files synced" % (TREE, sync_mirror()))
    print(flush=True)

    baselines, timeouts = {}, {}

    for judge in judges:

        built = build(judge)
        if built.returncode != 0:
            sys.exit("the baseline does not build:\n" + ((built.stdout or "") + (built.stderr or ""))[-3000:])

        started  = time.time()
        baseline = test(judge, only=only)
        seconds  = time.time() - started

        if baseline is TIMEOUT or baseline is None:
            sys.exit("the baseline's judge %s gave no summary" % judge)
        if baseline[0] != 0:
            sys.exit("the baseline of %s is not clean: %d of %d failed (%s)" % (judge, baseline[0], baseline[1], ", ".join(baseline[2])))

        # A mutant that hangs costs ten times the clean run, not half an hour.
        baselines[judge] = baseline
        timeouts[judge]  = max(180, int(seconds * 10))

        print("baseline: %s, %d tests, none failed, in %.0f s - a mutant gets %d s" % (judge, baseline[1], seconds, timeouts[judge]), flush=True)

    mutants = []
    spans   = {}
    for file in block["files"]:
        mutants.extend(genmut.mutants_for(os.path.join(TREE, file), file.replace("\\", "/")))
        markers = block.get("spans", {}).get(os.path.basename(file))
        if markers:
            spans[file.replace("\\", "/")] = span_of(os.path.join(TREE, file), markers)

    done = set()
    if os.path.exists(results):
        for line in io.open(results, encoding="utf-8"):
            fields = line.rstrip("\n").split("\t")
            if len(fields) >= 6:
                done.add((fields[0], fields[1], fields[2], fields[5]))

    print("%d mutants%s, %d recorded already\n" % (len(mutants),
                                                    "" if not spans else ", %d of them within the spans" % sum(1 for m in mutants if m[0] not in spans or m[1] in spans[m[0]]),
                                                    len(done)), flush=True)

    occurrences, counts, ran = {}, {}, 0

    def record(rel, number, op, nth, verdict, detail, original, mutated):
        with io.open(results, "a", encoding="utf-8") as f:
            f.write("\t".join([ rel, str(number), op, verdict, detail, str(nth), original.strip(), mutated.strip() ]) + "\n")
        counts[verdict] = counts.get(verdict, 0) + 1

    for index, (rel, number, op, original, mutated) in enumerate(mutants, start=1):

        key              = (rel, str(number), op)
        nth              = occurrences.get(key, 0)
        occurrences[key] = nth + 1

        if rel in spans and number not in spans[rel]:
            continue
        if key + (str(nth),) in done:
            continue
        if again and key + (str(nth),) not in survivors:
            continue
        if limit and ran >= limit:
            break
        ran += 1

        path = os.path.join(TREE, rel.replace("/", os.sep))
        text, newline, bom = read(path)
        lines = text.replace("\r\n", "\n").split("\n")

        if lines[number - 1] != original:
            record(rel, number, op, nth, "SETUP-ERROR", "the line is not as listed", original, mutated)
            continue

        try:

            lines[number - 1] = mutated + "  /*MUTANT*/"
            write(path, "\n".join(lines), newline, bom)

            outcome = judge_mutant(rel, number, judges, baselines, timeouts, only)

            if outcome is None:
                record(rel, number, op, nth, "NOT-VIABLE", "the compiler refuses it", original, mutated)
            else:
                record(rel, number, op, nth, outcome[0], outcome[1], original, mutated)

        finally:
            write(path, text, newline, bom)

        print("%4d/%d  %s:%d %s   (%s)" % (index, len(mutants), rel.split("/")[-1], number, op,
                                           ", ".join("%s %d" % kv for kv in sorted(counts.items()))), flush=True)

    # The mirror rebuilt as it is, so that the next block's baseline is the PKI's.
    for judge in judges:
        build(judge)

    print("\ndone: " + ", ".join("%s %d" % kv for kv in sorted(counts.items())))


if __name__ == "__main__":
    main()
