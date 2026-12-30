"""Request values followed through calls, returns, imports and exports (Task 116 part 4, D-126).

docker/node-test/autosp/flow.cjs parses the repo's files with a pinned parser, in the sandbox, and
never runs them. `--scan` lists what it finds with the whole path; Gate 3 runs it on the original
and the fixed files and compares. A link it can't follow is counted with its reason. Reaching a
time or memory limit, or a file it can't parse, is an error, never "no findings".

Off unless the operator sets `follow_calls = true` for the repo.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.discovery import STAGE, Runner, ScannerRun
from autosp.models import Finding, VerificationOutcome
from autosp.node.images import AUTOSP_DIR, BUILD_DIR, load_node_images, node_image_tag
from autosp.node.scan_files import select
from autosp.sandbox import SandboxSpec, job_workspace, readable_by_sandbox
from autosp.testing import build_patched_tree
from autosp.testplan import DEFAULT_NODE, image_present
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.rescan import DIFFER_ERROR, checked_command, files_differ
from autosp.workspace import EXCLUDED

TOOL = "autosp-flow"
TIMEOUT_S, MEMORY, HEAP_MB = 120.0, "1536m", 1024
CWES = ("CWE-89", "CWE-79")
VO = VerificationOutcome
REASONS = {
    "library": "into an installed package or its template tag",
    "unknown-call": "into a function it can't name",
    "unread-file": "into a file that isn't checked",
    "dynamic-import": "an import named when the program runs",
    "recursion": "into a function that calls itself",
    "stored": "kept on the request for a later handler",
    "template": "into a page template",
    "checked": "checked by the code before it is used",
    "maybe-not-sql": "text that may not be SQL",
    "limit": "past a size limit",
}


@dataclass
class Flow:
    """One analysis of one tree."""

    ok: bool
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    functions: int = 0
    files: int = 0

    def note(self) -> str:
        counts = Counter(str(g["reason"]) for g in self.gaps)
        what = "; ".join(f"{n} {REASONS.get(r, r)}" for r, n in sorted(counts.items()))
        return (
            f"followed {self.functions} function(s) in {self.files} file(s); "
            f"{len(self.gaps)} link(s) it could not follow" + (f": {what}" if what else "")
        )

    def record(self) -> dict[str, Any]:
        return {
            "functions": self.functions,
            "not_followed": dict(sorted(Counter(g["reason"] for g in self.gaps).items())),
            "examples": self.gaps[:20],
            "paths": [
                {k: f[k] for k in ("cwe", "file", "line", "path")} for f in self.findings[:50]
            ],
        }


def image() -> str:
    return node_image_tag(load_node_images()[DEFAULT_NODE])


def _parse(stdout: str, given: list[str]) -> Flow:
    d = json.loads(stdout)
    if d["autosp"] != "flow/1" or d["files"] != len(given):
        return Flow(False, "its result is not for the files it was given")
    flow = Flow(True, "", d["findings"], d["gaps"], int(d["functions"]), int(d["files"]))
    for f in [*flow.findings, *(f[k] for f in flow.findings for k in ("source", "sink"))]:
        if f["file"] not in given or not isinstance(f["line"], int):
            return Flow(False, "it named a file it was not given")
    if d["stopped"]:
        flow.ok, flow.error = False, f"it stopped at a limit ({d['stopped']})"
    elif d["more_gaps"]:
        flow.ok, flow.error = False, "more links it could not follow than it counts"
    elif d["errors"]:
        names = ", ".join(str(e["file"]) for e in d["errors"][:5])
        flow.ok, flow.error = False, f"could not read {len(d['errors'])} file(s): {names}"
    return flow


def analyse(
    copy: Callable[[Path], None],
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str = "-",
    stage: str = STAGE,
    inside: bool = False,
    present: Callable[[str], bool] = image_present,
) -> Flow:
    """copy: writes the tree to analyse. inside: also report a path that stays in one function
    (Gate 3; `--scan` leaves those to Semgrep's rules)."""
    tag = image()
    if not present(tag):
        return Flow(False, "the Node image is not built (run scripts/setup-test-images.sh node)")
    with job_workspace(prefix="autosp-flow-") as ws:
        with job_workspace(prefix="autosp-flow-tree-") as tree:
            copy(tree)
            given = sorted(select(tree).checked)
            for rel in given:
                (ws / "src" / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(tree / rel, ws / "src" / rel)
        if not given:
            return Flow(False, "no server-side JavaScript file to check")
        src = ws / "src"
        listed = json.dumps(given)
        # the list goes in the command, which nothing in the repo can change
        script = (
            'printf %s "$1" > /tmp/files.json && exec node --max-old-space-size='
            f"{HEAP_MB} --stack-size=3900 {AUTOSP_DIR}/flow.cjs /workspace/src /tmp/files.json "
            + ("inside" if inside else "across")
        )
        if len(listed) > 120_000:
            return Flow(False, "too many files for one analysis")
        command = checked_command(ws, src, ("sh", "-c", script, "autosp-flow", listed))
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=tag, command=command, workspace=ws, env=(("HOME", "/tmp"),),
            memory=MEMORY, timeout_s=TIMEOUT_S,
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
        tail = " ".join(result.stderr.split())[-200:]
        return Flow(False, f"it exited with code {result.exit_code}: {tail}".rstrip(": "))
    try:
        return _parse(result.stdout, given)
    except (ValueError, KeyError, TypeError):
        return Flow(False, "its output was not a result")


# ---------- --scan ----------


def path_text(found: dict[str, Any]) -> str:
    return " -> ".join(f"{s['file']}:{s['line']} {s['what']}" for s in found["path"])


def _message(found: dict[str, Any]) -> str:
    what = {
        "CWE-89": "SQL text built from a request value reaches a database query call",
        "CWE-79": "a request value that is not HTML-escaped reaches a response",
    }[found["cwe"]]
    return f"{what} ({found['cwe']}). Path: {path_text(found)}"


def scan(
    repo: Path, sarif: bytes | None, *, runner: Runner, usage: UsageLog, job_id: str,
    present: Callable[[str], bool] = image_present,
) -> tuple[ScannerRun, bytes | None, bytes | None, dict[str, Any]]:  # fmt: skip
    """The scanner's line, its SARIF, Semgrep's SARIF with paths added, and the record. A place
    Semgrep reports too stays one finding, Semgrep's, with the path in its message."""

    def copy(dst: Path) -> None:
        shutil.copytree(repo, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))

    flow = analyse(copy, runner=runner, usage=usage, job_id=job_id, present=present)
    run = ScannerRun(TOOL, "1", image(), f"@babel/parser {parser_version()}", "ok")
    run.note = flow.note()
    if not flow.ok:
        run.status = f"error: {flow.error}"
        if flow.findings:
            run.status += f"; {len(flow.findings)} finding(s) before that"
    if not flow.files:
        return run, None, sarif, flow.record()
    places: dict[tuple[str, str, int], dict[str, Any]] = {}
    for f in flow.findings:
        places.setdefault((f["cwe"], f["file"], f["line"]), f)
    total = len(places)
    sarif = _add_paths(sarif, places) if sarif is not None else None
    if total > len(places):
        run.note += f"; path added to {total - len(places)} of Semgrep's finding(s)"
    doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL, "version": "1", "rules": [
                {"id": f"autosp.flow.{c.replace('-', '').lower()}",
                 "properties": {"tags": [c]}} for c in CWES
            ]}},
            "results": [{
                "ruleId": f"autosp.flow.{cwe.replace('-', '').lower()}",
                "level": "error",
                "message": {"text": _message(f)},
                "locations": [_at(file, line)],
                "codeFlows": [{"threadFlows": [{"locations": [
                    {"location": {**_at(s["file"], s["line"]), "message": {"text": s["what"]}}}
                    for s in f["path"]
                ]}]}],
            } for (cwe, file, line), f in sorted(places.items())],
        }],
    }  # fmt: skip
    return run, json.dumps(doc, sort_keys=True).encode(), sarif, flow.record()


def _at(file: str, line: int) -> dict[str, Any]:
    return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line}}}


def _add_paths(sarif: bytes, places: dict[tuple[str, str, int], dict[str, Any]]) -> bytes:
    doc = json.loads(sarif)
    for run in doc.get("runs") or []:
        for res in run.get("results") or []:
            for loc in (res.get("locations") or [])[:1]:
                phys = loc.get("physicalLocation") or {}
                uri = str((phys.get("artifactLocation") or {}).get("uri", ""))
                line = int((phys.get("region") or {}).get("startLine") or 0)
                for cwe in CWES:
                    rule = cwe.replace("-", "").lower()
                    if (cwe, uri, line) in places and rule in str(res.get("ruleId")):
                        found = places.pop((cwe, uri, line))
                        res["message"]["text"] += f" Path: {path_text(found)}"
    return json.dumps(doc, sort_keys=True).encode()


def parser_version() -> str:
    tools = json.loads((BUILD_DIR / "tools.json").read_text("utf-8"))
    return str(tools["babel-parser"]["version"])


# ---------- Gate 3 ----------


@dataclass
class Recheck:
    problems: list[tuple[VerificationOutcome, str]]
    notes: list[str]


def _key(f: dict[str, Any]) -> tuple[str, ...]:
    """A path without its line numbers, which any fix moves."""
    s, k = f["source"], f["sink"]
    return (f["cwe"], s["file"], s["text"], f["file"], k["file"], k["text"])


def _show(key: tuple[str, ...]) -> str:
    cwe, src, text, built, sink, call = key
    return f"{cwe} {text} ({src}) through {built} to {call} ({sink})"


def compare(finding: Finding, before: Flow, after: Flow) -> Recheck:
    """Nothing here is ever a pass: it adds reasons against the fix, or none."""
    path, _, line = finding.location.rpartition(":")
    own = finding.source_tool == TOOL
    if not before.ok or not after.ok:
        which = "the original" if not before.ok else "the fixed files"
        why = f"followed values: error on {which} ({before.error or after.error}); not a pass"
        return Recheck([(VO.NEEDS_HUMAN_REVIEW, why)], [])
    mine = [
        f
        for f in before.findings
        if f["cwe"] == finding.category
        and any(p["file"] == path and str(p["line"]) == line for p in (f, f["sink"]))
    ]
    old, new = Counter(map(_key, before.findings)), Counter(map(_key, after.findings))
    targets = Counter(map(_key, mine))
    problems: list[tuple[VerificationOutcome, str]] = []
    for key in sorted(new):
        others = old[key] - targets[key]
        if new[key] > others and key in targets:
            problems.append((VO.NOT_FIXED, f"followed values: still there: {_show(key)}"))
        elif new[key] > old[key]:
            problems.append((VO.NOT_FIXED, f"followed values: a new path: {_show(key)}"))
        elif key in targets:  # as many as the other findings: which one is left isn't certain
            problems.append(
                (VO.NEEDS_HUMAN_REVIEW, f"followed values: unclear which is left: {_show(key)}")
            )
    if not mine:
        if own:
            why = "followed values: the finding's path is not seen in the original files"
            problems.append((VO.NEEDS_HUMAN_REVIEW, why))
        return Recheck(problems, [] if own else ["followed values: n/a for this finding"])

    def links(flow: Flow) -> Counter[tuple[str, str]]:
        return Counter((g["reason"], g["file"]) for g in flow.gaps)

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
        "stage": "verifier", "inside": True,
    }  # fmt: skip
    first = analyse(before, **common)
    return compare(finding, first, analyse(after, **common) if first.ok else first)
