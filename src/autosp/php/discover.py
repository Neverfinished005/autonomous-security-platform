"""`--scan` for a PHP repo: autosp's PHP rules on its own files (Task 119, D-133). The rules are
Gate 3's (verifier/rules/php/), without command injection. Which files, and what is counted instead:
scan_files.py. A file Semgrep could not read is a scanner error, never "nothing found".

One bug is one finding: hits of the same class on the same lines are joined into the smallest.
Which of them are likely bugs and which are only worth checking: php/flow.py (Task 120, D-134).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from autosp.discovery import RESCAN_ONLY_RULES, STAGE, Runner, ScannerRun, _relative_sarif
from autosp.ingest import parse_sarif
from autosp.node.discover import _SCAN, SPLIT
from autosp.php.scan_files import EXAMPLES, select
from autosp.sandbox import SandboxSpec, job_workspace, readable_by_sandbox
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.rescan import (
    DIFFER_ERROR,
    ScannerConfig,
    checked_command,
    copy_rules,
    files_differ,
    rules_for,
    rules_hash,
)

# One container reads this much; phpMyAdmin's 1,068 files need several (Task 120)
PART_FILES, PART_BYTES = 250, 2_500_000
SLOW_S = 60  # seconds per rule for a file that needed more than Semgrep's own 5
TIMED_OUT = "scanner timed out"


def coverage(database: str) -> str:
    return (
        "Built-in coverage is narrow. Semgrep runs autosp's PHP rules, and autosp-flow follows "
        "request values, on this repository's own PHP files, Blade and Twig templates only: SQL "
        "built from strings reaching a query call of PDO, mysqli, Laravel or Doctrine (CWE-89), "
        "and output without HTML escaping, or escaped but not for its place (CWE-79). A likely bug "
        "is a place a request value was followed to, through functions, files and templates. Worth "
        "checking is the rest: where the value comes from is not shown, or it was tested or quoted "
        "on the way. A page value is left out only when the page's code shows it is a number. A "
        "link that could not be followed is counted above; a value stored in a database, a file, a "
        "session or a queue, or passed to an installed package, is not followed further. Not "
        "checked: command injection (CWE-78), IDOR and every other class; test files, installed "
        "packages, generated files and other template languages (counted above); code in any other "
        f"language, JavaScript included. {database} These rules have been validated only on "
        "autosp's test apps and on bugs planted in copies of public repositories. No findings does "
        "not mean the code is secure."
    )


def _span(result: dict[str, Any]) -> tuple[str, int, int]:
    place = result["locations"][0]["physicalLocation"]
    region = place["region"]
    first = int(region["startLine"])
    return place["artifactLocation"]["uri"], first, int(region.get("endLine", first))


def one_each(sarif: bytes) -> tuple[bytes, int]:
    """(SARIF with one result per bug, how many were joined)."""
    doc = json.loads(sarif)
    joined = 0
    for run in doc["runs"]:
        kept: list[tuple[tuple[str, int, int], str, dict[str, Any]]] = []
        # the smallest first: a call inside a longer statement is the place to look at
        for r in sorted(run.get("results") or [], key=lambda r: _span(r)[2] - _span(r)[1]):
            path, first, last = _span(r)
            cwe = rule_class(str(r["ruleId"]))
            if any(p == path and c == cwe and a <= last and first <= b
                   for (p, a, b), c, _ in kept):  # fmt: skip
                joined += 1
                continue
            kept.append(((path, first, last), cwe, r))
        run["results"] = [r for _, _, r in sorted(kept, key=lambda k: k[0])]
    return json.dumps(doc, sort_keys=True).encode(), joined


def rule_class(rule_id: str) -> str:
    """`...rules.autosp.cwe89.x` -> `cwe89`"""
    rule = rule_id.rsplit("rules.", 1)[-1]
    return rule.split(".")[1] if rule.count(".") else rule


def _unread(report: dict[str, Any], given: list[str]) -> dict[str, str]:
    read = {str(p).removeprefix("src/") for p in report["paths"]["scanned"]}
    out = {p: "not read" for p in given if p not in read}
    for e in report["errors"]:
        path = str(e.get("path") or "").removeprefix("src/")
        kind = e.get("type")
        out[path or "(no file named)"] = str(kind[0] if isinstance(kind, list) else kind or "error")
    return out


def _scan_part(
    repo: Path, given: list[str], *, slow: bool, runner: Runner, usage: UsageLog, job_id: str,
    scanner: ScannerConfig,
) -> tuple[str, bytes | None, dict[str, str]]:  # fmt: skip
    """Semgrep on these files: (error or "", its SARIF, the files it could not read and why)."""
    with job_workspace(prefix="autosp-discover-php-") as ws:
        copy_rules(rules_for("php"), ws / "rules", *RESCAN_ONLY_RULES)
        src = ws / "src"
        for rel in given:
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / rel, src / rel)
        (src / ".semgrepignore").write_text("", "utf-8")
        scan = _SCAN.replace("--quiet src", f"--quiet --timeout {SLOW_S} src") if slow else _SCAN
        command = checked_command(ws, src, ("sh", "-c", scan))
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=scanner.image, command=command, workspace=ws, env=(("HOME", "/tmp"),),
            memory=scanner.memory, tmpfs_size="256m", timeout_s=scanner.timeout_s,
        )  # fmt: skip
        for _ in range(2):  # a stale file mount is retried once, as in the re-scan
            try:
                result = runner(spec)
            except OSError:
                return "scanner could not be started (is Docker running?)", None, {}
            usage.record(SandboxUsage(job_id, "-", STAGE, result.wall_seconds, float(spec.cpus)))
            if not files_differ(result):
                break
    if files_differ(result):
        return DIFFER_ERROR, None, {}
    if result.timed_out:
        return TIMED_OUT, None, {}
    if result.exit_code != 0:
        tail = " ".join(result.stderr.split())[-300:]
        return f"scanner exited with code {result.exit_code}: {tail}".rstrip(": "), None, {}
    try:
        raw, _, report = result.stdout.partition(SPLIT)
        sarif = _relative_sarif(raw)
        invocations = [i for r in json.loads(sarif)["runs"] for i in r.get("invocations") or []]
        unread = _unread(json.loads(report), given)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return "scanner output was not SARIF and a list of the files it read", None, {}
    if any(i.get("executionSuccessful") is False for i in invocations):
        return "scanner reported an unsuccessful run", None, {}
    return "", sarif, unread


def _parts(repo: Path, files: list[str]) -> list[list[str]]:
    """The files in runs of a size one container finishes, so one slow file can't stop them all."""
    out: list[list[str]] = [[]]
    size = 0
    for rel in files:
        n = (repo / rel).stat().st_size
        if out[-1] and (len(out[-1]) >= PART_FILES or size + n > PART_BYTES):
            out.append([])
            size = 0
        out[-1].append(rel)
        size += n
    return out


def run_semgrep(
    repo: Path, *, runner: Runner, usage: UsageLog, job_id: str, scanner: ScannerConfig
) -> tuple[ScannerRun, bytes | None, dict[str, Any]]:
    """The scanner's line, its SARIF (None on error) and which files were checked or left out."""
    files = select(repo)
    note = files.note()
    with job_workspace(prefix="autosp-discover-php-rules-") as ws:
        copy_rules(rules_for("php"), ws / "rules", *RESCAN_ONLY_RULES)
        run = ScannerRun("semgrep", scanner.version, scanner.image, rules_hash(ws / "rules"), "ok")
    run.note = note
    if not files.checked:
        run.status = f"error: no PHP file to check ({note})"
        return run, None, files.record()
    todo = [(part, False) for part in _parts(repo, files.checked)]
    unread: dict[str, str] = {}
    reports: list[bytes] = []
    while todo:
        given, slow = todo.pop(0)
        error, sarif, missed = _scan_part(
            repo, given, slow=slow, runner=runner, usage=usage, job_id=job_id, scanner=scanner
        )
        if error == TIMED_OUT and len(given) > 1:
            half = len(given) // 2
            todo[:0] = [(given[:half], slow), (given[half:], slow)]
            continue
        if error == TIMED_OUT and len(files.checked) > 1:
            unread[given[0]] = "timed out on its own"
            continue
        if error or sarif is None:
            run.status = f"error: {error}"
            return run, None, files.record()
        again = [p for p in missed if p in given]
        if again and not slow:  # once more, alone and with more time, before it is an error
            sarif = _without(sarif, set(again))
            todo += [([p], True) for p in again]
            missed = {p: why for p, why in missed.items() if p not in again}
        unread.update(missed)
        reports.append(sarif)
    try:
        sarif, joined = one_each(_one_run(reports))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        run.status = "error: scanner output was not SARIF and a list of the files it read"
        return run, None, files.record()
    record = files.record()
    record["joined"] = joined
    if unread:  # never "no findings": something was not looked at
        found = len(parse_sarif(sarif, "count").findings)
        names = ", ".join(f"{p} ({why})" for p, why in sorted(unread.items())[:5])
        more = f" and {len(unread) - 5} more" if len(unread) > 5 else ""
        run.status = (
            f"error: could not fully read {len(unread)} of {len(files.checked)} PHP file(s): "
            f"{names}{more}; {found} finding(s) in the rest; {note}"
        )
        record["unread"] = {"count": len(unread), "examples": sorted(unread)[:EXAMPLES]}
    return run, sarif, record


def _without(sarif: bytes, files: set[str]) -> bytes:
    doc = json.loads(sarif)
    for run in doc["runs"]:
        run["results"] = [r for r in run.get("results") or [] if _span(r)[0] not in files]
    return json.dumps(doc, sort_keys=True).encode()


def _one_run(reports: list[bytes]) -> bytes:
    """The parts' reports as the one run they are: same tool, same rules."""
    if not reports:
        raise ValueError("no report")
    doc = json.loads(reports[0])
    for other in reports[1:]:
        for run in json.loads(other)["runs"]:
            doc["runs"][0].setdefault("results", []).extend(run.get("results") or [])
    return json.dumps(doc, sort_keys=True).encode()
