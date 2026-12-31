"""Request values followed through a PHP repo, and what that says about a scan (Task 120, D-134,
D-135).

docker/php-test/autosp/flow.php parses the repo's files with the pinned nikic/php-parser, in the
sandbox, and never loads or runs them. `--scan` uses it to split what was found:

- likely bug: a request value was followed to the place. Only these go on to fixing by default.
- worth checking: printed or used unescaped, but where the value comes from isn't shown; or it was
  tested or quoted on the way; or it was escaped, but not for its place. All of them are listed.

A page value is left out only when the page's own code shows it is a number, and it is counted.
Gate 3 runs the same reading on the original and the fixed files and can only add reasons against a
fix. A limit, a file it can't read or a crash is an error, never "no findings".
"""

from __future__ import annotations

import json
import os
import shutil
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.discovery import STAGE, Runner, ScannerRun
from autosp.models import Finding, VerificationOutcome
from autosp.node.flow import Recheck, path_text
from autosp.php.images import AUTOSP_DIR, load_php_images, php_image_tag
from autosp.php.scan_files import EXAMPLES, select
from autosp.sandbox import SandboxSpec, job_workspace, readable_by_sandbox
from autosp.testing import build_patched_tree
from autosp.testplan import DEFAULT_PHP, image_present
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.rescan import DIFFER_ERROR, checked_command, files_differ
from autosp.workspace import EXCLUDED

TOOL = "autosp-flow"
PARSER = "nikic/php-parser 5.10.0"
TIMEOUT_S, MEMORY, PHP_MEMORY = 290.0, "2g", "1900M"
FILES_EACH, MOST_PARTS = 300, 8  # a large repo is followed in parts
AT_ONCE = max(2, min(4, os.cpu_count() or 2))
CWES = ("CWE-89", "CWE-79")
VO = VerificationOutcome
REASONS = {
    "library": "into an installed package or a PHP function it doesn't know",
    "unknown-call": "into a method with many versions",
    "dynamic-include": "a file or a variable named when the program runs",
    "recursion": "into a function that calls itself",
    "stored": "kept in an object for a later call",
    "template": "into a page it can't name or fully read",
    "quoted": "through strip_tags()",
    "encoded": "through json_encode()",
    "checked": "cleaned to letters and digits",
    "maybe-not-sql": "text that may not be SQL",
    "limit": "past a size limit",
}
UNKNOWN = "used without escaping; where the value comes from is not shown"


@dataclass
class Flow:
    """One reading of one tree."""

    ok: bool
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    places: list[dict[str, Any]] = field(default_factory=list)
    numbers: dict[str, bool] = field(default_factory=dict)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    functions: int = 0
    files: int = 0

    def note(self) -> str:
        counts = Counter(str(g["reason"]) for g in self.gaps)
        what = "; ".join(f"{n} {REASONS[r]}" for r, n in sorted(counts.items()))
        return (
            f"followed {self.functions} function(s) in {self.files} file(s); "
            f"{len(self.gaps)} link(s) it could not follow" + (f": {what}" if what else "")
        )

    def record(self) -> dict[str, Any]:
        return {
            "functions": self.functions,
            "not_followed": dict(sorted(Counter(g["reason"] for g in self.gaps).items())),
            "examples": self.gaps[:EXAMPLES],
            "paths": [
                {k: f[k] for k in ("cwe", "file", "line", "path")}
                for f in self.findings
                if not f["weak"]
            ][:50],
        }


def image() -> str:
    return php_image_tag(load_php_images()[DEFAULT_PHP])


def _parse(stdout: str, given: list[str]) -> Flow:
    d = json.loads(stdout)
    if d["autosp"] != "flow/1" or d["files"] != len(given):
        return Flow(False, "its result is not for the files it was given")
    names = set(given)
    flow = Flow(
        True, "", d["findings"], d["places"], d["numbers"], d["gaps"], int(d["functions"]),
        int(d["files"]),
    )  # fmt: skip
    ends = [f[k] for f in flow.findings for k in ("source", "sink")]
    for f in [*flow.findings, *flow.places, *flow.gaps, *ends]:
        if f["file"] not in names or not isinstance(f["line"], int):
            return Flow(False, "it named a file it was not given")
    if any(g["reason"] not in REASONS for g in flow.gaps):
        return Flow(False, "its result has a reason autosp doesn't know")
    if d["stopped"]:
        flow.ok, flow.error = False, f"it stopped at a limit ({d['stopped']})"
    elif d["more_gaps"]:
        flow.ok, flow.error = False, "more links it could not follow than it counts"
    elif d["errors"]:
        shown = ", ".join(str(e["file"]) for e in d["errors"][:5])
        flow.ok, flow.error = False, f"could not read {len(d['errors'])} file(s): {shown}"
    return flow


def _order(f: dict[str, Any]) -> tuple[bool, int]:
    return bool(f.get("weak")), len(f.get("path", []))


def _join(parts: list[Flow]) -> Flow:
    """The parts of one reading: every part read the same files from other starting points."""
    out = parts[0]
    for flow in parts[1:]:
        if out.ok and not flow.ok:
            out.ok, out.error = False, flow.error
        out.findings += flow.findings
        out.places += flow.places
        out.gaps += flow.gaps
        for place, number in flow.numbers.items():
            out.numbers[place] = number and out.numbers.get(place, True)

    def each(items: list[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
        best: dict[tuple[Any, ...], dict[str, Any]] = {}
        for x in sorted(items, key=_order):
            best.setdefault(tuple(x[k] for k in keys), x)
        return [best[k] for k in sorted(best)]

    out.findings = each(out.findings, "file", "line", "cwe")
    # SQL text built on one line and run on another is one bug: reported where it is built
    where = {(f["file"], f["line"]): bool(f["weak"]) for f in out.findings if f["cwe"] == "CWE-89"}

    def again(f: dict[str, Any]) -> bool:
        joins = [(p["file"], p["line"]) for p in f["path"] if p["what"] == "joined to SQL text"]
        return any(
            p in where and p != (f["file"], f["line"]) and where[p] <= bool(f["weak"])
            for p in joins
        )

    out.findings = [f for f in out.findings if not again(f)]
    out.places = each(out.places, "file", "line", "why")
    out.gaps = each(out.gaps, "file", "line", "reason")
    return out


def analyse(
    copy: Callable[[Path], None],
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str = "-",
    stage: str = STAGE,
    strict: bool = False,
    present: Callable[[str], bool] = image_present,
) -> Flow:
    """copy: writes the tree to read. strict: a quoting function clears nothing (Gate 3)."""
    tag = image()
    if not present(tag):
        return Flow(False, "the PHP image is not built (run scripts/setup-test-images.sh php)")
    with job_workspace(prefix="autosp-flow-") as ws:
        with job_workspace(prefix="autosp-flow-tree-") as tree:
            copy(tree)
            given = sorted(select(tree).checked)
            for rel in given:
                (ws / "src" / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(tree / rel, ws / "src" / rel)
        if not given:
            return Flow(False, "no PHP file to check")
        listed = json.dumps(given)
        if len(listed) > 1_000_000:
            return Flow(False, "too many files for one reading")
        # the list goes in the command, which nothing in the repo can change
        pieces = [listed[i : i + 100_000] for i in range(0, len(listed), 100_000)]
        parts = min(MOST_PARTS, -(-len(given) // FILES_EACH))
        base = checked_command(ws, ws / "src", ())
        readable_by_sandbox(ws)

        def one(part: int) -> Flow:
            script = (
                'printf %s "$@" > /tmp/files.json && ulimit -s unlimited 2>/dev/null; exec php '
                f"-n -d memory_limit={PHP_MEMORY} {AUTOSP_DIR}/flow.php /workspace/src "
                f"/tmp/files.json {'strict' if strict else 'scan'} {part} {parts}"
            )
            spec = SandboxSpec(
                image=tag, command=(*base, "sh", "-c", script, "autosp-flow", *pieces),
                workspace=ws, env=(("HOME", "/tmp"),), memory=MEMORY, timeout_s=TIMEOUT_S,
            )  # fmt: skip
            for _ in range(2):  # a stale file mount is retried once, as in the re-scan
                try:
                    result = runner(spec)
                except OSError:
                    return Flow(False, "it could not be started (is Docker running?)")
                usage.record(
                    SandboxUsage(job_id, finding_id, stage, result.wall_seconds, float(spec.cpus))
                )
                if not files_differ(result):
                    break
            else:
                return Flow(False, DIFFER_ERROR)
            if result.timed_out:
                return Flow(False, "it timed out")
            if result.exit_code != 0:
                tail = " ".join((result.stderr or result.stdout).split())[-200:]
                return Flow(False, f"it exited with code {result.exit_code}: {tail}".rstrip(": "))
            try:
                return _parse(result.stdout, given)
            except (ValueError, KeyError, TypeError):
                return Flow(False, "its output was not a result")

        with ThreadPoolExecutor(min(parts, AT_ONCE)) as pool:
            return _join(list(pool.map(one, range(parts))))


# ---------- --scan ----------


@dataclass
class Split:
    run: ScannerRun
    likely: bytes | None  # the follower's own findings, with their paths
    semgrep: bytes | None  # Semgrep's results that are likely bugs, with the path added
    rest: bytes | None  # the second group, as SARIF: fixed only when the operator asks
    worth_checking: list[dict[str, Any]]  # the second group, every one of them
    record: dict[str, Any]


def _rule(cwe: str) -> str:
    return f"autosp.flow.{cwe.replace('-', '').lower()}"


def _at(file: str, line: int) -> dict[str, Any]:
    return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line}}}


def _message(f: dict[str, Any]) -> str:
    what = {
        "CWE-89": "SQL text built from a request value reaches a database query call",
        "CWE-79": "a request value reaches a page without the escaping its place needs",
    }[f["cwe"]]
    return f"{what} ({f['cwe']}). Path: {path_text(f)}"


def _own_sarif(results: list[dict[str, Any]]) -> bytes | None:
    if not results:
        return None
    driver = {
        "name": TOOL, "version": "1",
        "rules": [{"id": _rule(c), "properties": {"tags": [c]}} for c in CWES],
    }  # fmt: skip
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
    return json.dumps(doc, sort_keys=True).encode()


def _result(f: dict[str, Any], text: str) -> dict[str, Any]:
    out = {
        "ruleId": _rule(f["cwe"]),
        "level": "error",
        "message": {"text": text},
        "locations": [_at(f["file"], f["line"])],
    }
    if f.get("path"):
        steps = [
            {"location": {**_at(s["file"], s["line"]), "message": {"text": s["what"]}}}
            for s in f["path"]
        ]
        out["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
    return out


def split(sarif: bytes | None, flow: Flow) -> tuple[Split, int, list[str]]:
    """(the two groups, Semgrep results that got a path, page values shown to be numbers)"""
    from autosp.php.discover import _span, rule_class

    sure = [f for f in flow.findings if not f["weak"]]
    unsure = [f for f in flow.findings if f["weak"]]
    used: set[int] = set()
    given: list[tuple[str, int, int, str]] = []  # what Semgrep already lists
    worth: list[dict[str, Any]] = []
    numbers: list[str] = []
    pathed = 0
    doc = json.loads(sarif) if sarif is not None else {"runs": []}
    rest_doc = json.loads(sarif) if sarif is not None else {"runs": []}
    for run, rest in zip(doc["runs"], rest_doc["runs"], strict=True):
        kept, left = [], []
        for res in run.get("results") or []:
            path, first, last = _span(res)
            cwe = rule_class(str(res["ruleId"])).replace("cwe", "CWE-")

            def here(f: dict[str, Any], p: str = path, a: int = first, b: int = last,
                     c: str = cwe) -> bool:  # fmt: skip
                return f["cwe"] == c and any(
                    x["file"] == p and a <= x["line"] <= b for x in (f, f["sink"])
                )

            hits = [f for f in sure if here(f)]
            given.append((path, first, last, cwe))
            if hits:
                used.update(id(f) for f in hits)
                res["message"]["text"] += f" Path: {path_text(hits[0])}"
                pathed += 1
                kept.append(res)
                continue
            looked = [flow.numbers[k] for n in range(first, last + 1)
                      if (k := f"{path}:{n}") in flow.numbers]  # fmt: skip
            if flow.ok and cwe == "CWE-79" and looked and all(looked):
                numbers.append(f"{path}:{first}")
                continue
            why = next((f["weak"] for f in unsure if here(f)), "")
            left.append(res)
            worth.append({
                "cwe": cwe, "file": path, "line": first, "tool": "semgrep",
                "why": f"a request value reaches it, but {why}" if why else UNKNOWN,
                "rule": str(res["ruleId"]).rsplit("rules.", 1)[-1],
            })  # fmt: skip
        run["results"], rest["results"] = kept, left

    def listed(f: dict[str, Any], cwe: str) -> bool:
        return any(p == f["file"] and a <= f["line"] <= b and c == cwe for p, a, b, c in given)

    likely = [_result(f, _message(f)) for f in sure if id(f) not in used]
    given += [(f["file"], f["line"], f["line"], f["cwe"]) for f in sure]
    extra = []
    for f in unsure:
        if not listed(f, f["cwe"]):
            given.append((f["file"], f["line"], f["line"], f["cwe"]))
            why = f"a request value reaches it, but {f['weak']}"
            extra.append(_result(f, f"Worth checking: {why}. {_message(f)}"))
            worth.append({**{k: f[k] for k in ("cwe", "file", "line")}, "tool": TOOL, "why": why,
                          "rule": _rule(f["cwe"])})  # fmt: skip
    for place in flow.places:
        f = {"cwe": "CWE-79", **place}
        if place["sure"] and not listed(f, "CWE-79"):
            given.append((f["file"], f["line"], f["line"], "CWE-79"))
            why = f"a value escaped for HTML text is put in {place['why']}"
            extra.append(_result(f, f"Worth checking: {why} (CWE-79)"))
            worth.append({"cwe": "CWE-79", "file": f["file"], "line": f["line"], "tool": TOOL,
                          "why": why, "rule": _rule("CWE-79")})  # fmt: skip
    left_out = [d for d in (json.dumps(rest_doc, sort_keys=True).encode()
                            if any(r["results"] for r in rest_doc["runs"]) else None,
                            _own_sarif(extra)) if d is not None]  # fmt: skip
    from autosp.discovery import merge_sarif

    worth.sort(key=lambda w: (w["file"], w["line"], w["cwe"]))
    run = ScannerRun(TOOL, "1", image(), PARSER, "ok")
    out = Split(
        run,
        _own_sarif(likely),
        json.dumps(doc, sort_keys=True).encode() if sarif is not None else None,
        merge_sarif(left_out),
        worth,
        flow.record(),
    )
    return out, pathed, sorted(numbers)


def scan(
    repo: Path, sarif: bytes | None, *, runner: Runner, usage: UsageLog, job_id: str,
    present: Callable[[str], bool] = image_present,
) -> Split:  # fmt: skip
    def copy(dst: Path) -> None:
        shutil.copytree(repo, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))

    flow = analyse(copy, runner=runner, usage=usage, job_id=job_id, present=present)
    out, pathed, numbers = split(sarif, flow)
    run = out.run
    run.note = flow.note()
    if pathed:
        run.note += f"; {pathed} of Semgrep's finding(s) have a path and are likely bugs"
    if numbers:
        run.note += f"; {len(numbers)} page value(s) shown to be numbers not reported"
        out.record["numbers"] = {"count": len(numbers), "examples": numbers[:EXAMPLES]}
    if not flow.ok:
        run.status = f"error: {flow.error}; without it every other finding is only worth checking"
    return out


# ---------- Gate 3 ----------


def _place(f: dict[str, Any]) -> tuple[str, str, str]:
    """A place without its line number, which any fix moves."""
    return f["cwe"], f["file"], f["code"]


def compare(finding: Finding, before: Flow, after: Flow) -> Recheck:
    """Nothing here is ever a pass: it adds reasons against the fix, or none."""
    path, _, line = finding.location.rpartition(":")
    own = finding.source_tool == TOOL
    if not before.ok or not after.ok:
        which = "the original" if not before.ok else "the fixed files"
        why = f"followed values: error on {which} ({before.error or after.error}); not a pass"
        if own or before.ok:  # a fix that makes a file unreadable is the fix's doing
            return Recheck([(VO.NEEDS_HUMAN_REVIEW, why)], [])
        return Recheck([], [why])
    mine = [
        f
        for f in before.findings
        if f["cwe"] == finding.category
        and any(p["file"] == path and str(p["line"]) == line for p in (f, f["sink"]))
    ]
    sure, weak = ([f for f in after.findings if bool(f["weak"]) is w] for w in (False, True))
    old, new = Counter(map(_place, before.findings)), Counter(map(_place, sure))
    targets = Counter(map(_place, mine))
    problems: list[tuple[VerificationOutcome, str]] = []
    for key in sorted(new):
        shown = f"{key[0]} {key[1]}: {key[2][:100]}"
        if key in targets and new[key] > old[key] - targets[key]:
            problems.append((VO.NOT_FIXED, f"followed values: still there: {shown}"))
        elif new[key] > old[key]:
            problems.append((VO.NOT_FIXED, f"followed values: a new path: {shown}"))
    for key in sorted(set(map(_place, weak))):
        if (key in targets or key not in old) and key not in new:
            why = next(f["weak"] for f in weak if _place(f) == key)
            shown = f"{key[0]} {key[1]}: {key[2][:100]}"
            problems.append(
                (VO.NEEDS_HUMAN_REVIEW, f"followed values: still reaches it, but {why}: {shown}")
            )
    was, now = (Counter((p["file"], p["why"]) for p in f.places if p["sure"])
                for f in (before, after))  # fmt: skip
    for (file, why), n in sorted((now - was).items()):
        what = f"followed values: {n} value(s) escaped for HTML text now in {why} in {file}"
        problems.append((VO.NOT_FIXED, what))
    if not mine:
        if own:
            why = "followed values: the finding's path is not seen in the original files"
            problems.append((VO.NEEDS_HUMAN_REVIEW, why))
        return Recheck(problems, [] if own else ["followed values: no path to this finding"])

    def links(flow: Flow) -> Counter[tuple[str, str]]:
        return Counter((g["reason"], g["file"]) for g in flow.gaps if g["reason"] != "encoded")

    for (reason, file), n in sorted((links(after) - links(before)).items()):
        why = f"followed values: {n} new link(s) it can't follow in {file}: {REASONS[reason]}"
        problems.append((VO.NEEDS_HUMAN_REVIEW, why))
    return Recheck(problems, ["followed values: checked again on the original and the fixed files"])


def recheck(
    finding: Finding, original: Path, patch: BluePatch, *, runner: Runner, usage: UsageLog,
    job_id: str,
) -> Recheck:  # fmt: skip
    if finding.category not in CWES:
        return Recheck([], [])

    def before(dst: Path) -> None:
        shutil.copytree(original, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))

    def after(dst: Path) -> None:
        build_patched_tree(original, patch, dst)

    common: dict[str, Any] = {
        "runner": runner, "usage": usage, "job_id": job_id, "finding_id": finding.finding_id,
        "stage": "verifier", "strict": True,
    }  # fmt: skip
    first = analyse(before, **common)
    return compare(finding, first, analyse(after, **common))
