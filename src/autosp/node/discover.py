"""`--scan` for a JavaScript repo: autosp's JavaScript rules on its server-side files (Task 112,
D-119). The rules are Gate 3's (verifier/rules/javascript/), without command injection.

Semgrep drops files without saying so: what the repo's own .semgrepignore names, files over 1 MB,
test folders, and a file it can't parse gives a warning and no results. So autosp picks the files
itself (scan_files.py), hands over only those with an empty ignore list and no size limit, and
checks Semgrep's own list of what it read. A file it could not read is a scanner error; findings in
the other files are kept.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from autosp.discovery import RESCAN_ONLY_RULES, STAGE, Runner, ScannerRun, _relative_sarif
from autosp.ingest import parse_sarif
from autosp.node import react
from autosp.node.page import is_page_file
from autosp.node.scan_files import EXAMPLES, Selection, js_files, select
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

SPLIT = "\n@@ autosp: files read @@\n"
# One Semgrep run, two reports: SARIF for ingest, JSON for the files it read and its errors.
_SCAN = (
    "semgrep scan --config rules --sarif --json-output=/tmp/autosp.json --metrics=off "
    "--disable-version-check --no-git-ignore --disable-nosem --max-target-bytes 0 --quiet src "
    "|| exit $?; "
    f"printf '%s' '{SPLIT}'; cat /tmp/autosp.json"
)


FOLLOWED = (
    "A request's query, body, params, headers and cookies are also followed through calls, "
    "returns, imports and exports between this repository's own checked files (autosp-flow); a "
    "link it could not follow is counted above, and a value stored in a database, kept for a "
    "later handler or passed to an installed package is not followed further. "
)


BROWSER_COVERED = (
    " Browser code was checked too, by 2 more rules (.js, .mjs, .cjs and .jsx only): a value put "
    "into dangerouslySetInnerHTML, innerHTML, outerHTML, insertAdjacentHTML, srcDoc or "
    "document.write without a sanitizer, and an address a visitor can set used as a link without a "
    "check of its scheme. Such a link on a plain HTML element is left out, and counted above, when "
    "the lock file shows React 19 or later, which blocks javascript: addresses itself. Any other "
    "link built from a value is not reported, and neither is a value that jQuery, a template "
    "or a library writes into the page."
)


def coverage(database: str, follow_calls: bool = False, browser_pages: bool = False) -> str:
    """The coverage line for JavaScript; `database` is osv-scanner's sentence, the same as ever.
    follow_calls: the analysis of Task 116 part 4 (flow.py) ran too."""
    return (
        "Built-in coverage is narrow. Semgrep runs 2 autosp rules on this repository's server-side "
        "JavaScript only (.js, .cjs, .mjs, .jsx): SQL built from strings reaching a database query "
        "call (CWE-89) and HTML built from unescaped input (CWE-79). "
        + (
            FOLLOWED
            if follow_calls
            else "A value is followed inside "
            "one function, not from one function or file to another. "
        )
        + "A get, all, each, run or exec "
        "call is not reported when its text can only be a key or a web address. Not checked: "
        "command injection "
        "(CWE-78), IDOR and every other class; "
        + ("" if browser_pages else "browser code, ")
        + "bundled or minified files, test "
        "files, TypeScript, Vue, Svelte and templates (counted above); code in any other language; "
        "and the code of installed packages."
        + (BROWSER_COVERED if browser_pages else "")
        + f" {database} These rules have been validated only on "
        "autosp's test apps and on bugs planted in copies of 3 public repositories. No findings "
        "does not mean the code is secure."
    )


def _unread(report: dict[str, Any], files: Selection) -> dict[str, str]:
    """Files Semgrep was given but did not fully read: path -> why."""
    read = {str(p).removeprefix("src/") for p in report["paths"]["scanned"]}
    out = {p: "not read" for p in files.checked if p not in read}
    for e in report["errors"]:
        path = str(e.get("path") or "").removeprefix("src/")
        out[path or "(no file named)"] = str(e.get("type") or "error")
    return out


def _pages(repo: Path) -> Selection:
    out = Selection()
    for rel, path in js_files(repo):
        if is_page_file(rel, path.read_text("utf-8", "replace")):
            out.checked.append(rel)
    return out


def run_semgrep(
    repo: Path,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    scanner: ScannerConfig,
    pages: bool = False,
) -> tuple[ScannerRun, bytes | None, dict[str, Any]]:
    """The scanner's line, its SARIF (None on error) and which files were checked or left out.
    pages: the browser rules on the browser code instead (Task 116, D-127)."""
    files = _pages(repo) if pages else select(repo)
    note = f"checked {len(files.checked)} browser file(s)" if pages else files.note()
    with job_workspace(prefix="autosp-discover-js-") as ws:
        rules = ws / "rules"
        own = rules_for("javascript/browser" if pages else "javascript")
        copy_rules(own, rules, *RESCAN_ONLY_RULES)
        if pages:  # marks the links React writes itself (Task 117); never a finding
            shutil.copyfile(rules_for("javascript/react") / "links.yml", rules / "links.yml")
        name = "semgrep-browser" if pages else "semgrep"
        run = ScannerRun(name, scanner.version, scanner.image, rules_hash(rules), "ok")
        run.note = note
        if not files.checked:
            # no browser code: nothing for these rules, and the server-side run says the rest
            if not pages:
                run.status = f"error: no server-side JavaScript file to check ({note})"
            return run, None, files.record()
        src = ws / "src"
        for rel in files.checked:
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / rel, src / rel)
        (src / ".semgrepignore").write_text("", "utf-8")  # empty: no default ignore list either
        command = checked_command(ws, src, ("sh", "-c", _SCAN))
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
        return run, None, files.record()
    if result.timed_out:
        run.status = "error: scanner timed out"
        return run, None, files.record()
    if result.exit_code != 0:
        tail = " ".join(result.stderr.split())[-300:]
        run.status = f"error: scanner exited with code {result.exit_code}: {tail}".rstrip(": ")
        return run, None, files.record()
    try:
        raw, _, report = result.stdout.partition(SPLIT)
        sarif = _relative_sarif(raw)
        invocations = [i for r in json.loads(sarif)["runs"] for i in r.get("invocations") or []]
        unread = _unread(json.loads(report), files)
        blocked: list[str] = []
        if pages:
            sarif, blocked = react.leave_out_blocked(sarif, repo)
    except (ValueError, KeyError, TypeError, AttributeError):
        run.status = "error: scanner output was not SARIF and a list of the files it read"
        return run, None, files.record()
    if any(i.get("executionSuccessful") is False for i in invocations):
        run.status = "error: scanner reported an unsuccessful run"
        return run, None, files.record()
    record = files.record()
    if blocked:  # counted, never dropped silently
        note = run.note = (
            f"{note}; {len(blocked)} link(s) not reported: the lock file shows React "
            f"{react.FIRST_BLOCKING} or later, which blocks javascript: addresses"
        )
        record["links_react_blocks"] = {"count": len(blocked), "examples": blocked[:EXAMPLES]}
    if unread:  # never "no findings": something was not looked at
        found = len(parse_sarif(sarif, "count").findings)
        names = ", ".join(f"{p} ({why})" for p, why in sorted(unread.items())[:5])
        more = f" and {len(unread) - 5} more" if len(unread) > 5 else ""
        run.status = (
            f"error: could not fully read {len(unread)} of {len(files.checked)} JavaScript "
            f"file(s): {names}{more}; {found} finding(s) in the rest; {note}"
        )
        record["unread"] = {"count": len(unread), "examples": sorted(unread)[:EXAMPLES]}
    return run, sarif, record
