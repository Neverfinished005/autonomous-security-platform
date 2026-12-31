"""Gate 3 scanner re-scan (Task 025, D-039).

Semgrep CE (pinned image, pinned rules, offline) scans the original and the patched tree inside the
sandbox. The comparison is location-tolerant: a hit is keyed by (rule, file, enclosing function), so
a line the patch merely moved is not "new". No model is involved.

  original finding still reported on the patched tree   -> NOT_FIXED
  a new ERROR-severity hit introduced by the patch       -> REGRESSION
  the scanner could not run or parse                     -> NEEDS_HUMAN_REVIEW (never a pass)
  our rules do not detect the finding on the original    -> "n/a" for the finding (the scanner did
                                                            not re-check it); new hits still count

For JavaScript the original finding is compared exactly, by its line (exact_match.py, D-118).
"""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import tomllib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.models import Finding, VerificationOutcome
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.testing import build_patched_tree
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier import exact_match
from autosp.workspace import EXCLUDED

RULES_DIR = Path(__file__).parent / "rules"
SCANNERS = Path(__file__).resolve().parents[3] / "config" / "scanners.toml"
STAGE = "verifier"
LINE_TOLERANCE = 3
VO = VerificationOutcome
Runner = Callable[[SandboxSpec], SandboxResult]
NOT_RECHECKED = (
    "n/a: the finding's rule is not in autosp's pinned set, so the scanner did not re-check "
    "this finding"
)
LEFT = "also reported in this file before the fix, on lines it does not change (not this finding)"
SEMGREP = (
    "semgrep",
    "scan",
    "--config",
    "/workspace/rules",
    "--json",
    "--metrics=off",
    "--disable-version-check",
    "--no-git-ignore",
    "--quiet",
    "/workspace/src",
)
# Task 103 (the Task 101 flake): with `verify`, the scan's own container checks, before and after
# Semgrep reads them, that the files it sees are byte for byte what autosp wrote. The manifest
# lists every file's sha256; its own hash comes on the command line, which no file mount can make
# stale. A scanner that read an empty or half-written file would report "no results", which must
# never mean "bug gone" or "function removed".
MANIFEST = "autosp-files.sha256"
FILES_DIFFER = 97
_CHECKED = (
    'h="$1"; shift; m=/workspace/' + MANIFEST + "; "
    'ok() { [ "$(sha256sum "$m" | cut -d " " -f 1)" = "$h" ] '
    '&& { [ ! -s "$m" ] || sha256sum -c "$m" >/dev/null 2>&1; }; }; '
    'bad() { echo "autosp: the scanned files differ from what autosp wrote" >&2; exit 97; }; '
    'ok || bad; "$@"; rc=$?; ok || bad; exit "$rc"'
)
DIFFER_ERROR = (
    "the scanner's container saw files that differ from what autosp wrote (sha256, checked "
    "inside the container; retried once), so its results can't be trusted"
)


@dataclass(frozen=True)
class ScannerConfig:
    image: str
    version: str
    timeout_s: float
    memory: str


def load_scanner(path: Path = SCANNERS) -> ScannerConfig:
    s = tomllib.loads(path.read_text("utf-8"))["semgrep"]
    if "@sha256:" not in s["image"]:
        raise ValueError("scanners.toml: the Semgrep image must be pinned by digest")
    return ScannerConfig(s["image"], s["version"], float(s["timeout_s"]), s["memory"])


def rules_for(language: str) -> Path:
    """A language's own rules are in RULES_DIR/<language>/ (Task 100); the rest are top level."""
    own = RULES_DIR / language
    return own if own.is_dir() else RULES_DIR


def copy_rules(rules: Path, dst: Path, *skip: str) -> None:
    """One folder's rules only: never its notes or the language folders below it."""

    def ignore(folder: str, names: list[str]) -> list[str]:
        patterns = shutil.ignore_patterns("*.md", *skip)(folder, names)
        return [n for n in names if n in patterns or (Path(folder) / n).is_dir()]

    shutil.copytree(rules, dst, ignore=ignore)


def rules_hash(directory: Path = RULES_DIR) -> str:
    h = hashlib.sha256()
    for path in sorted(directory.glob("*.yml")):
        h.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


@dataclass(frozen=True)
class Hit:
    rule: str
    path: str
    line: int
    severity: str
    cwe: str
    function: str | None
    end_line: int = 0
    message: str = ""  # the rule's message, with metavariables filled in

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rule, self.path, self.function or "<module>")


@dataclass
class Scan:
    ok: bool
    hits: list[Hit] = field(default_factory=list)
    error: str = ""


def _enclosing_function(source: str, line: int) -> str | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    best: tuple[int, str] | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            end = node.end_lineno or node.lineno
            if node.lineno <= line <= end and (best is None or node.lineno > best[0]):
                best = (node.lineno, node.name)
    return best[1] if best else None


def parse_output(result: SandboxResult, src_root: Path) -> Scan:
    """Turn Semgrep's JSON into hits; any doubt is an error, never an empty (passing) scan."""
    if result.timed_out:
        return Scan(False, error="scanner timed out")
    if result.exit_code != 0:
        tail = " ".join(result.stderr.split())[-300:]  # bounded, for diagnosis
        return Scan(
            False, error=f"scanner exited with code {result.exit_code}: {tail}".rstrip(": ")
        )
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return Scan(False, error="scanner output was not JSON")
    if data.get("errors"):
        first = data["errors"][0]
        return Scan(False, error=f"scanner reported errors: {first.get('type', 'unknown')}")
    hits = []
    for r in data.get("results", []):
        check = str(r["check_id"])
        rule = check[check.find("autosp.") :] if "autosp." in check else check
        rel = str(r["path"]).removeprefix("/workspace/src/")
        line = int(r["start"]["line"])
        source_file = src_root / rel
        source = source_file.read_text("utf-8") if source_file.is_file() else ""
        extra = r.get("extra", {})
        hits.append(
            Hit(
                rule,
                rel,
                line,
                str(extra.get("severity", "")),
                str((extra.get("metadata") or {}).get("cwe", "")),
                _enclosing_function(source, line) if rel.endswith(".py") else None,
                int(r.get("end", {}).get("line", line)),
                str(extra.get("message", "")),
            )
        )
    return Scan(True, hits)


def scan_tree(
    tree_builder: Callable[[Path], None],
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    scanner: ScannerConfig,
    rules: Path = RULES_DIR,
    verify: bool = False,
) -> Scan:
    """verify: check inside the container that it scans exactly the files autosp wrote (by
    sha256); a mismatch is retried once, then an error (never an empty, passing scan)."""
    with job_workspace(prefix="autosp-scan-") as ws:
        src = ws / "src"
        src.mkdir()
        tree_builder(src)
        copy_rules(rules, ws / "rules")
        command = checked_command(ws, src, SEMGREP) if verify else SEMGREP
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=scanner.image,
            command=command,
            workspace=ws,
            env=(("HOME", "/tmp"),),
            memory=scanner.memory,
            tmpfs_size="256m",
            timeout_s=scanner.timeout_s,
        )
        for _ in range(2 if verify else 1):
            try:
                result = runner(spec)
            except OSError:
                return Scan(False, error="scanner could not be started (is Docker running?)")
            usage.record(
                SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus))
            )
            if not (verify and files_differ(result)):
                return parse_output(result, src)
        return Scan(False, error=DIFFER_ERROR)


def checked_command(ws: Path, src: Path, command: tuple[str, ...]) -> tuple[str, ...]:
    """The command, run only if the container sees src's files exactly as autosp wrote them."""
    manifest = file_manifest(src)
    (ws / MANIFEST).write_bytes(manifest)
    digest = hashlib.sha256(manifest).hexdigest()
    return ("sh", "-c", _CHECKED, "autosp-scan", digest, *command)


def file_manifest(src: Path) -> bytes:
    """`sha256sum -c` lines for every file under src, as the container sees them."""
    lines = [
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  /workspace/src/"
        f"{p.relative_to(src).as_posix()}\n"
        for p in sorted(src.rglob("*"))
        if p.is_file()
    ]
    return "".join(lines).encode("utf-8")


def files_differ(result: SandboxResult) -> bool:
    return result.exit_code == FILES_DIFFER and "differ from what autosp wrote" in (
        result.stderr or ""
    )


@dataclass
class Rescan:
    # "pass" | "fail" | "n/a" | "error" | "unclear" (Task 111): the explicit Gate 3 re-scan result
    status: str
    outcome: VerificationOutcome
    details: list[str]
    record: dict[str, Any]


@dataclass(frozen=True)
class Sources:
    """The finding's file before and after the fix, and what else the fix changes (Task 111)."""

    before: str
    after: str
    other_files: list[str]
    functions: list[tuple[int, int]] | None = None  # PHP (Task 119): the original's, by line


def _sources(
    finding: Finding,
    original: Path,
    patch: BluePatch,
    functions: list[tuple[int, int]] | None = None,
) -> Sources:
    path, _ = _location(finding)
    file = original / path
    before = file.read_text("utf-8") if file.is_file() else ""
    after = patch.patched_files.get(path, before)
    return Sources(before, after or "", sorted(p for p in patch.patched_files if p != path),
                   functions)  # fmt: skip


def _location(finding: Finding) -> tuple[str, int]:
    path, _, line = finding.location.rpartition(":")
    return (path, int(line)) if line.isdigit() else (finding.location, 0)


def compare(
    finding: Finding,
    original: Scan,
    patched: Scan,
    scanner: ScannerConfig,
    rules: Path = RULES_DIR,
    sources: Sources | None = None,
) -> Rescan:
    """sources: compare the exact finding (Task 111, JavaScript); None: by rule, file, function."""
    record: dict[str, Any] = {
        "scanner": f"semgrep {scanner.version}",
        "image": scanner.image,
        "rules_sha256": rules_hash(rules),
    }
    if not original.ok or not patched.ok:
        error = original.error or patched.error
        record.update(status="error", error=error)
        return Rescan(
            "error",
            VO.NEEDS_HUMAN_REVIEW,
            [f"re-scan: error ({error}); not a pass, a human must review"],
            record,
        )

    path, line = _location(finding)
    anchors = [
        h
        for h in original.hits
        if h.path == path
        and (not h.cwe or h.cwe == finding.category)
        and (abs(h.line - line) <= LINE_TOLERANCE)
    ]
    anchor_keys = {h.key for h in anchors}
    before = Counter(h.key for h in original.hits if h.severity == "ERROR")
    after = Counter(h.key for h in patched.hits if h.severity == "ERROR")
    new = [
        f"{rule} at {p} in {fn}" for (rule, p, fn), n in (after - before).items() for _ in range(n)
    ]
    still = sorted(f"{rule} at {p} in {fn}" for rule, p, fn in anchor_keys if after[(rule, p, fn)])
    unclear: list[str] = []
    left: list[str] = []
    if sources is not None and anchors:
        found = exact_match.match(
            path, line, anchors, original.hits,
            [h for h in patched.hits if h.severity == "ERROR"],
            sources.before, sources.after, sources.other_files,
            sources.functions,
        )  # fmt: skip
        still, unclear, left = found.still, found.unclear, found.left
        record.update(match_unclear=unclear, other_findings_left=left)
    record.update(
        original_hits=len(original.hits),
        patched_hits=len(patched.hits),
        finding_rechecked=bool(anchors),
        finding_still_reported=still,
        new_error_hits=new,
    )
    details: list[str] = []
    outcomes: list[VerificationOutcome] = []
    if not anchors:
        details.append(f"re-scan: {NOT_RECHECKED}")
    elif still:
        details.append("re-scan: original finding still reported: " + "; ".join(still))
        outcomes.append(VO.NOT_FIXED)
    elif unclear:
        details.append("re-scan: unclear whether the finding is gone: " + "; ".join(unclear))
        outcomes.append(VO.NEEDS_HUMAN_REVIEW)
    else:
        details.append("re-scan: original finding no longer reported")
    if left:
        details.append(f"re-scan: {LEFT}: " + "; ".join(left))
    if new:
        details.append("re-scan: new ERROR finding introduced: " + "; ".join(new))
        outcomes.append(VO.REGRESSION)
    else:
        details.append("re-scan: no new ERROR findings")

    if VO.NOT_FIXED in outcomes:
        status, outcome = "fail", VO.NOT_FIXED
    elif VO.REGRESSION in outcomes:
        status, outcome = "fail", VO.REGRESSION
    elif VO.NEEDS_HUMAN_REVIEW in outcomes:
        status, outcome = "unclear", VO.NEEDS_HUMAN_REVIEW
    elif not anchors:
        status, outcome = "n/a", VO.VERIFIED_FIXED  # new-issue check passed; finding not re-checked
    else:
        status, outcome = "pass", VO.VERIFIED_FIXED
    record["status"] = status
    return Rescan(status, outcome, details, record)


def rescan(
    finding: Finding,
    original: Path,
    patch: BluePatch,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    scanner: ScannerConfig | None = None,
    rules: Path = RULES_DIR,
    verify: bool = False,
    exact: bool = False,
    functions: list[tuple[int, int]] | None = None,
) -> Rescan:
    """verify: the scanned files are checked inside the container (scan_tree). exact: compare the
    exact finding, not its rule and file (Task 111)."""
    cfg = scanner or load_scanner()

    def copy_original(dst: Path) -> None:
        shutil.copytree(original, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))

    def build_patched(dst: Path) -> None:
        build_patched_tree(original, patch, dst)

    common: dict[str, Any] = {
        "runner": runner,
        "usage": usage,
        "job_id": job_id,
        "finding_id": finding.finding_id,
        "scanner": cfg,
        "rules": rules,
        "verify": verify,
    }
    before = scan_tree(copy_original, **common)
    after = scan_tree(build_patched, **common) if before.ok else Scan(False, error=before.error)
    sources = _sources(finding, original, patch, functions) if exact else None
    return compare(finding, before, after, cfg, rules, sources)
