"""The PHPUnit and Pest command, and the check on its results (Task 118, D-129).

autosp's supervisor (docker/php-test/autosp/) runs the suite in a child process and alone writes
the results. Its first line, before any repo code runs, is the hash of a secret. When the suite has
ended and every process it left is killed, it writes one line per planned test, a summary, and the
secret with a hash over exactly those lines. Text the suite prints can't carry the secret, so a run
counts only if the hashes fit; anything else is an error, never a pass.

Limit: tests, the code they test and PHPUnit share one process, as in any PHP suite. Code written to
reach into PHPUnit or autosp's reporter from there could report a failing test as passed. Printing,
exiting, crashing, killing processes and writing to autosp's channels don't get that far. A FIX that
could is refused before any run counts (guard.py), and Gate 2's verdicts are made outside that
process, on Xdebug's trace (Task 119, D-130). A repo whose own code does it goes to a person.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any

from autosp.php.images import AUTOSP_DIR
from autosp.sandbox import SandboxResult
from autosp.unittest_output import OUTPUT_LIMIT, UnitTestRun

RUNNERS = frozenset({"phpunit", "pest"})
DEFAULT_RUNNER = "phpunit"
# No coverage driver is installed, log files aren't wanted and the result cache can't be kept.
OWN_ARGS = ("--no-coverage", "--no-logging", "--do-not-cache-result")
# Arguments that move the tests to processes autosp's reporter can't see, or run none.
REFUSED_ARGS = re.compile(
    r"-p(?:=?\d+)?|--(?:parallel|processes|list-\w+|version|help|generate-\w+|migrate-\w+|"
    r"check-version|init|coverage|mutate|watch|profile|no-extensions)(?:[=-].*)?"
)
_RUN = re.compile(r"^AUTOSP-RUN ([0-9a-f]{64})$", re.M)
_END = re.compile(r"^AUTOSP-END ([0-9a-f]{64}) ([0-9a-f]{64})$", re.M)
_BLOCK = re.compile(r"^AUTOSP-(?:TEST|SUMMARY) .*$", re.M)
_LOADED = re.compile(r"^AUTOSP-LOADED (.*)$", re.M)  # Task 119: written by the supervisor alone
_STATUSES = ("passed", "failed", "errors", "skipped")
_JUDGED = re.compile(r"test_p\d{3}")  # judge.php's names; a suite's always hold "::"
_CHATTER = 1400  # characters kept of what the suite itself printed
REASONS = "autosp: why tests failed:"


# Task 119 (D-131): a test's name as autosp prints it, on its own or with one data set
TEST_NAME = re.compile(
    r"[A-Za-z_\x80-\uffff][\w\\\x80-\uffff]{0,300}::(?!.*_{13})[\w\x80-\uffff]{1,300}(?:#[^\n\"]{1,100})?"
)
_PEST = "::__pest_evaluable_"


def _pest_text(run: str) -> str:
    """Pest names a method after its text: "_" becomes "__", any other sign or space "_". Every
    text a run of underscores can come from, and no other."""
    ways: list[list[str]] = [[""], [r"[^a-zA-Z0-9_\x80-\xff]"]]
    for n in range(2, len(run) + 1):
        ways.append([w + ways[1][0] for w in ways[n - 1]] + [w + "_" for w in ways[n - 2]])
    return f"(?:{'|'.join(ways[len(run)])})"


def _filtered(name: str) -> str:
    """One test_exclude name as the text PHPUnit (or Pest, by its description) filters on."""
    test, _, data = name.partition("#")
    ends = "(?: with data set .*)?"
    if data:
        ends = " with data set " + (f"#{data}" if data.isdigit() else re.escape(f'"{data}"'))
        ends += r"(?: \(.*)?"
    folder, pest, text = test.partition(_PEST)
    if not pest:
        return re.escape(test) + ends
    parts = [_pest_text(p) if p.startswith("_") else re.escape(p) for p in re.split("(_+)", text)]
    return re.escape(folder.removeprefix("P\\")) + "::" + "".join(parts) + ends


def name_filter(names: tuple[str, ...], only: bool = False) -> tuple[str, ...]:
    """PHPUnit's --filter for every test but these, or (only) for just these."""
    if not names:
        return ()
    text = "|".join(_filtered(n) for n in names).replace("/", r"\/")
    return ("--filter", f"/^(?:{text})$/s" if only else f"/^(?!(?:{text})$)/s")


def command(
    runner: str, args: tuple[str, ...], folder: str = "", exclude: tuple[str, ...] = ()
) -> tuple[str, ...]:
    supervisor = f"{AUTOSP_DIR}/supervisor"
    args = (*name_filter(exclude), *args)
    return (
        supervisor, "-d", "memory_limit=-1", f"{supervisor}.php", runner, folder or ".",
        *OWN_ARGS, *args,
    )  # fmt: skip


def own_command(args: tuple[str, ...], folder: str, target: str) -> tuple[str, ...]:
    """autosp's own tests in `target` (Task 119, D-130), always with PHPUnit: Pest runs on it."""
    supervisor = f"{AUTOSP_DIR}/supervisor"
    return (
        supervisor, "-d", "memory_limit=-1", f"{supervisor}.php", "own", folder or ".", target,
        *args,
    )  # fmt: skip


def loaded(output: str) -> list[dict[str, Any]] | None:
    """The repo's own files a Gate 2 run loaded that use reflection or name the test runner; None:
    no such run."""
    found = _LOADED.findall(output)
    try:
        out = json.loads(found[-1]) if found else None
    except ValueError:
        return None
    return out if isinstance(out, list) else None


def results(stdout: str) -> list[dict[str, str]] | None:
    """The supervisor's test lines, or None unless this output holds exactly one run whose
    secret, results and summary fit together."""
    runs, ends, block = _RUN.findall(stdout), _END.findall(stdout), _BLOCK.findall(stdout)
    if len(runs) != 1 or len(ends) != 1 or not block:
        return None
    secret, seal = ends[0]
    text = "".join(line + "\n" for line in block)
    if hashlib.sha256(secret.encode()).hexdigest() != runs[0]:
        return None
    if hashlib.sha256(f"{secret}\n{text}".encode()).hexdigest() != seal:
        return None
    try:
        tests = [json.loads(line.split(" ", 1)[1]) for line in block[:-1]]
        summary = json.loads(block[-1].removeprefix("AUTOSP-SUMMARY "))
        counts = Counter(t["status"] for t in tests)
    except (ValueError, KeyError, TypeError):
        return None
    if summary != {s: counts[s] for s in _STATUSES} or set(counts) - set(_STATUSES):
        return None
    return tests


def _reasons(tests: list[dict[str, str]]) -> str:
    """The commonest first lines of the failures, how many tests each stopped, and one of them."""
    bad = [t for t in tests if t["status"] in ("failed", "errors")]
    first: dict[str, str] = {}
    lines: Counter[str] = Counter()
    for t in bad:
        reason = t["message"].strip().partition("\n")[0][:240]
        first.setdefault(reason, t["name"][:200])
        lines[reason] += 1
    return "".join(
        f"{REASONS} {n} of {len(bad)}: {m} (first: {first[m]})\n" for m, n in lines.most_common(4)
    )


def parse(result: SandboxResult) -> UnitTestRun:
    """The run in the shape every gate reads. It has an error, so is never a pass, when the results
    can't be trusted, it timed out, the exit code doesn't fit, or no test passed."""
    out = result.stdout or ""
    tests = results(out)
    chatter = "\n".join(
        line for line in f"{out}\n{result.stderr or ''}".splitlines()
        if not line.startswith("AUTOSP-")
    ).strip()  # fmt: skip
    if tests is None or result.timed_out:
        text = f"{chatter}\nautosp: the test run gave no results autosp can trust"
        return UnitTestRun(
            0, 0, 1, 0, result.exit_code, result.timed_out, text.strip()[-OUTPUT_LIMIT:]
        )
    counts = Counter(t["status"] for t in tests)
    errors, bad = counts["errors"], counts["failed"] + counts["errors"]
    good = bad == 0 and counts["passed"] > 0
    # Gate 2's own verdicts, all "can't be judged": the gate reads them, and never as a pass
    unjudged = 0 < counts["skipped"] == len(tests) and all(
        _JUDGED.fullmatch(t["name"]) for t in tests
    )
    if result.exit_code != (0 if good else 1) or not (counts["passed"] or bad or unjudged):
        errors = max(errors, 1)
    own = [t for t in tests if t["name"] == "autosp" and t["status"] == "errors"]
    notes = "".join(f"AUTOSP-LOADED {line}\n" for line in _LOADED.findall(out)[-1:])
    block, tail = notes + _reasons(tests), "".join(f"{line}\n" for line in _BLOCK.findall(out))
    room = OUTPUT_LIMIT - len(block) - 2
    head = chatter[-_CHATTER:]
    text = f"{head}\n{tail[-max(room - len(head), 0) :]}\n{block}"[-OUTPUT_LIMIT:]
    return UnitTestRun(
        ran=sum(counts.values()) - len(own),  # autosp's own line about the run is no test
        failures=counts["failed"],
        errors=errors,
        skipped=counts["skipped"],
        exit_code=result.exit_code,
        timed_out=False,
        output=text,
    )
