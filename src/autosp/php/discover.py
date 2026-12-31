"""`--scan` for a PHP repo: autosp's PHP rules on its own files (Task 119, D-133). The rules are
Gate 3's (verifier/rules/php/), without command injection. Which files, and what is counted instead:
scan_files.py. A file Semgrep could not read is a scanner error, never "nothing found".

One bug is one finding: hits of the same class on the same lines are joined into the smallest. In a
page, a value named like a number (`$task['id']`, `$nb_tasks`) is counted and not reported.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from autosp.discovery import RESCAN_ONLY_RULES, STAGE, Runner, ScannerRun, _relative_sarif
from autosp.ingest import parse_sarif
from autosp.node.discover import _SCAN, SPLIT
from autosp.php.scan_files import EXAMPLES, Selection, select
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

PAGE_RULE = "autosp.cwe79.php-page-prints-variable"
_NUMBER = re.compile(
    r"\$(?:\w+(?:->\w+|\[[^\]]*\])*(?:->|\[['\"]))?"
    r"(?:id|nb|count|position|total|\w+_(?:id|count|position|total|limit)|nb_\w+)(?:['\"]\])?"
    r"\s*;?\s*\?>$",
    re.I,
)


def coverage(database: str) -> str:
    return (
        "Built-in coverage is narrow. Semgrep runs autosp's PHP rules on this repository's own PHP "
        "files, Blade and Twig templates only: SQL built from strings reaching a query call of "
        "PDO, mysqli, Laravel or Doctrine (CWE-89), and output without HTML escaping through echo, "
        "print, short tags, Blade's {!! !!} and Twig's raw filter (CWE-79). A value is followed "
        "inside one function, not from one function, file or template to another. In a page, a "
        "value whose name says it is a number or an id is counted, not reported. Not checked: "
        "command injection (CWE-78), HTML returned by helpers and printed by a call, escaping that "
        "is wrong for its place beyond the plain cases, IDOR and every other class; test files, "
        "installed packages, generated files and other template languages (counted above); code in "
        f"any other language, JavaScript included. {database} These rules have been validated only "
        "on autosp's test app and on bugs planted in copies of public repositories. No findings "
        "does not mean the code is secure."
    )


def _span(result: dict[str, Any]) -> tuple[str, int, int]:
    place = result["locations"][0]["physicalLocation"]
    region = place["region"]
    first = int(region["startLine"])
    return place["artifactLocation"]["uri"], first, int(region.get("endLine", first))


def one_each(sarif: bytes, repo: Path) -> tuple[bytes, int, list[str]]:
    """(SARIF with one result per bug, how many were joined, number-like page values left out)."""
    doc = json.loads(sarif)
    joined, numbers = 0, []
    for run in doc["runs"]:
        kept: list[tuple[tuple[str, int, int], str, dict[str, Any]]] = []
        # the smallest first: a call inside a longer statement is the place to look at
        for r in sorted(run.get("results") or [], key=lambda r: _span(r)[2] - _span(r)[1]):
            path, first, last = _span(r)
            rule = str(r["ruleId"]).rsplit("rules.", 1)[-1]
            shown = r["locations"][0]["physicalLocation"]["region"].get("snippet", {}).get("text")
            if rule.endswith(PAGE_RULE) and _only_numbers(repo / path, first, last, shown):
                numbers.append(f"{path}:{first}")
                continue
            cwe = rule.split(".")[1] if rule.count(".") else rule
            if any(p == path and c == cwe and a <= last and first <= b
                   for (p, a, b), c, _ in kept):  # fmt: skip
                joined += 1
                continue
            kept.append(((path, first, last), cwe, r))
        run["results"] = [r for _, _, r in sorted(kept, key=lambda k: k[0])]
    return json.dumps(doc, sort_keys=True).encode(), joined, sorted(numbers)


def _only_numbers(file: Path, first: int, last: int, shown: str | None) -> bool:
    """Every value this page line prints is named like a number."""
    lines = file.read_text("utf-8", "replace").splitlines()[first - 1 : last]
    printed = re.findall(
        r"(?is)<\?(?:=|php\s+(?:echo|print)\b)\s*(\$(?!this\b).*?\?>)", "\n".join(lines)
    )
    plain = [
        p for p in printed if re.match(r"\$\w+(?:->\w+(?!\s*\()|\[[^\]\n(]*\])*\s*;?\s*\?>", p)
    ]
    return bool(plain) and all(_NUMBER.fullmatch(p) for p in plain)


def _unread(report: dict[str, Any], files: Selection) -> dict[str, str]:
    read = {str(p).removeprefix("src/") for p in report["paths"]["scanned"]}
    out = {p: "not read" for p in files.checked if p not in read}
    for e in report["errors"]:
        path = str(e.get("path") or "").removeprefix("src/")
        kind = e.get("type")
        out[path or "(no file named)"] = str(kind[0] if isinstance(kind, list) else kind or "error")
    return out


def run_semgrep(
    repo: Path, *, runner: Runner, usage: UsageLog, job_id: str, scanner: ScannerConfig
) -> tuple[ScannerRun, bytes | None, dict[str, Any]]:
    """The scanner's line, its SARIF (None on error) and which files were checked or left out."""
    files = select(repo)
    note = files.note()
    with job_workspace(prefix="autosp-discover-php-") as ws:
        rules = ws / "rules"
        copy_rules(rules_for("php"), rules, *RESCAN_ONLY_RULES)
        run = ScannerRun("semgrep", scanner.version, scanner.image, rules_hash(rules), "ok")
        run.note = note
        if not files.checked:
            run.status = f"error: no PHP file to check ({note})"
            return run, None, files.record()
        src = ws / "src"
        for rel in files.checked:
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / rel, src / rel)
        (src / ".semgrepignore").write_text("", "utf-8")
        command = checked_command(ws, src, ("sh", "-c", _SCAN))
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=scanner.image, command=command, workspace=ws, env=(("HOME", "/tmp"),),
            memory=scanner.memory, tmpfs_size="256m", timeout_s=scanner.timeout_s,
        )  # fmt: skip
        for _ in range(2):  # a stale file mount is retried once, as in the re-scan
            try:
                result = runner(spec)
            except OSError:
                run.status = "error: scanner could not be started (is Docker running?)"
                return run, None, files.record()
            usage.record(SandboxUsage(job_id, "-", STAGE, result.wall_seconds, float(spec.cpus)))
            if not files_differ(result):
                break
    if files_differ(result):
        run.status = f"error: {DIFFER_ERROR}"
    elif result.timed_out:
        run.status = "error: scanner timed out"
    elif result.exit_code != 0:
        tail = " ".join(result.stderr.split())[-300:]
        run.status = f"error: scanner exited with code {result.exit_code}: {tail}".rstrip(": ")
    if run.status != "ok":
        return run, None, files.record()
    try:
        raw, _, report = result.stdout.partition(SPLIT)
        sarif = _relative_sarif(raw)
        invocations = [i for r in json.loads(sarif)["runs"] for i in r.get("invocations") or []]
        unread = _unread(json.loads(report), files)
        sarif, joined, numbers = one_each(sarif, repo)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        run.status = "error: scanner output was not SARIF and a list of the files it read"
        return run, None, files.record()
    if any(i.get("executionSuccessful") is False for i in invocations):
        run.status = "error: scanner reported an unsuccessful run"
        return run, None, files.record()
    record = files.record()
    record["joined"] = joined
    if numbers:  # counted, never dropped silently
        note = run.note = f"{note}; {len(numbers)} page value(s) named like a number not reported"
        record["named_like_numbers"] = {"count": len(numbers), "examples": numbers[:EXAMPLES]}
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
