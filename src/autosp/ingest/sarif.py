"""SARIF 2.1.0 -> normalized Finding objects (Task 002).

Pure parsing: no network, no subprocess. All scanner text is stored verbatim as data and is never
interpreted. Each finding keeps a reference back to the immutable raw payload by SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Any

from autosp.ingest.profiles import Profile, select_profile
from autosp.models import Finding

MAX_SARIF_BYTES = 20 * 1024 * 1024
SUPPORTED_VERSION = "2.1.0"
DEFAULT_CONFIDENCE = 0.5  # never derived from severity
MAX_BASE_CHAIN = 8  # originalUriBaseIds links followed before giving up (Task 300)

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_DRIVE_RE = re.compile(r"^[A-Za-z]:/")
_LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


class IngestError(ValueError):
    """The SARIF payload is malformed, unsupported or too large. Nothing is ingested."""


@dataclass
class IngestResult:
    raw_sha256: str
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _obj(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IngestError(f"{where}: expected object")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise IngestError(f"{where}: expected array")
    return value


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _severity(rule: dict[str, Any], result: dict[str, Any]) -> str:
    score_raw = _obj(rule.get("properties", {}), "rule.properties").get("security-severity")
    if score_raw is not None:
        try:
            score = float(score_raw)
        except (TypeError, ValueError):
            score = -1.0
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
    level = _str(result.get("level")) or _str(
        _obj(rule.get("defaultConfiguration", {}), "rule.defaultConfiguration").get("level")
    )
    return _LEVEL_SEVERITY.get(level or "warning", "medium")


def _cwe(rule: dict[str, Any], profile: Profile, prefer: Collection[str]) -> str:
    """The first CWE the caller prefers (its enabled classes), else the first, else "unknown".
    CodeQL tags several (py/reflective-xss: CWE-79 and CWE-116), so tag order alone must not
    decide whether a finding is in an enabled class (Task 300)."""
    props = _obj(rule.get("properties", {}), "rule.properties")
    candidates: list[Any] = []
    for key in profile.cwe_property_keys:
        value = props.get(key)
        candidates.extend(value if isinstance(value, list) else [value])
    candidates.extend(props.get("tags", []) or [])
    found: list[str] = []
    for item in candidates:
        if isinstance(item, str) and (m := _CWE_RE.search(item)):
            cwe = f"CWE-{int(m.group(1))}"  # normalizes CodeQL's zero-padded "cwe-089"
            if cwe not in found:
                found.append(cwe)
    return next((c for c in found if c in prefer), found[0] if found else "unknown")


def _is_absolute(path: str) -> bool:
    return path.startswith("/") or bool(_DRIVE_RE.match(path))


def _with_bases(uri: str, base_id: str | None, bases: dict[str, Any], where: str) -> str:
    """Put the uriBaseId chain from run.originalUriBaseIds in front of a relative uri. An id with
    no definition (CodeQL's %SRCROOT%) is the repository root. Raises ValueError on a loop or a
    chain longer than MAX_BASE_CHAIN."""
    seen: list[str] = []
    while base_id is not None and base_id in bases and not _is_absolute(_to_path(uri)):
        if base_id in seen or len(seen) >= MAX_BASE_CHAIN:
            raise ValueError(f"uriBaseId chain {' -> '.join([*seen, base_id])}")
        seen.append(base_id)
        base = _obj(bases[base_id], f"{where}.originalUriBaseIds[{base_id!r}]")
        prefix = _str(base.get("uri")) or ""
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        uri = prefix + uri
        base_id = _str(base.get("uriBaseId"))
    return uri


def _to_path(uri: str) -> str:
    """A SARIF uri as a /-separated path: a file: URI unwrapped, %-escapes decoded, a leading ./
    dropped. Nothing else changes, so a clean relative path keeps its finding id."""
    if uri[:5].lower() == "file:":
        uri = urllib.parse.urlsplit(uri).path
    path = urllib.parse.unquote(uri).replace("\\", "/")
    if path.startswith("/") and _DRIVE_RE.match(path[1:]):  # file:///C:/x -> C:/x
        path = path[1:]
    while path.startswith("./"):
        path = path[2:]
    return path


def _in_repo(path: str, repo_files: frozenset[str] | None, where: str, warnings: list[str]) -> str:
    """An absolute path made repository-relative: the longest repository path it ends with, on a
    folder boundary. Without a file list, or with no match, the path stays as reported."""
    if repo_files is None or not _is_absolute(path):
        return path
    parts = path.split("/")
    for i in range(1, len(parts)):
        candidate = "/".join(parts[i:])
        if candidate in repo_files:
            warnings.append(f"{where}: {path!r} made repository-relative: {candidate!r}")
            return candidate
    warnings.append(f"{where}: {path!r} is not in the repository; kept as reported")
    return path


def _location(
    result: dict[str, Any],
    bases: dict[str, Any],
    repo_files: frozenset[str] | None,
    where: str,
    warnings: list[str],
) -> tuple[str, str]:
    """Return ("path:line", snippet), the path normalised (Task 300)."""
    locations = result.get("locations") or []
    if not isinstance(locations, list) or not locations:
        return "<none>", ""
    phys = _obj(_obj(locations[0], "location").get("physicalLocation", {}), "physicalLocation")
    art = _obj(phys.get("artifactLocation", {}), "artifactLocation")
    uri = _str(art.get("uri"))
    if not uri:
        path = "<none>"
    else:
        try:
            uri = _with_bases(uri, _str(art.get("uriBaseId")), bases, where)
        except ValueError as exc:
            warnings.append(f"{where}: {exc} loops or is too long; uri used as written")
        path = _in_repo(_to_path(uri), repo_files, where, warnings)
    region = _obj(phys.get("region", {}), "region")
    line = region.get("startLine")
    snippet = _str(_obj(region.get("snippet", {}), "snippet").get("text")) or ""
    return (f"{path}:{line}" if isinstance(line, int) else path), snippet


def _split(location: str) -> tuple[str, str]:
    path, _, line = location.rpartition(":")
    return (path, line) if path and line.isdigit() else (location, "")


def _identity(result: dict[str, Any], location: str, snippet: str, profile: Profile) -> str:
    """Last part of the ID: the tool's fingerprint if it gives one, else the line (Task 057).
    Path and rule are always in the ID too, so a placeholder fingerprint (Semgrep OSS writes
    "requires login" for every result) can't merge findings across files or rules."""
    for key in ("fingerprints", "partialFingerprints"):
        prints = result.get(key)
        if isinstance(prints, dict) and prints:
            preferred = [k for k in profile.fingerprint_keys if k in prints]
            k = preferred[0] if preferred else sorted(prints)[0]
            return f"{key}:{k}:{prints[k]}"
    line = _split(location)[1]
    return f"line:{line}" if line else "snippet:" + " ".join(snippet.split())


def parse_sarif(
    raw: bytes,
    assessment_id: str,
    *,
    prefer_cwes: Collection[str] = (),
    repo_files: Collection[str] | None = None,
) -> IngestResult:
    """prefer_cwes: classes to choose first when a rule has several CWEs (the enabled classes).
    repo_files: the repository's posix paths, so absolute paths can be made relative."""
    files = frozenset(repo_files) if repo_files is not None else None
    if len(raw) > MAX_SARIF_BYTES:
        raise IngestError(f"payload exceeds {MAX_SARIF_BYTES} bytes")
    try:
        doc = _obj(json.loads(raw), "document")
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IngestError(f"invalid JSON: {exc}") from exc
    if doc.get("version") != SUPPORTED_VERSION:
        raise IngestError(f"unsupported SARIF version {doc.get('version')!r}")
    runs = _list(doc.get("runs"), "runs")

    raw_sha = hashlib.sha256(raw).hexdigest()
    findings: list[Finding] = []
    warnings: list[str] = []
    seen: dict[str, int] = {}
    for i, run_any in enumerate(runs):
        run = _obj(run_any, f"runs[{i}]")
        driver = _obj(_obj(run.get("tool"), f"runs[{i}].tool").get("driver"), "driver")
        tool = _str(driver.get("name"))
        if not tool:
            raise IngestError(f"runs[{i}].tool.driver.name missing")
        profile, known = select_profile(tool)
        if not known:
            warnings.append(f"runs[{i}]: unknown tool {tool!r}; generic SARIF profile used")
        rules = {
            r["id"]: r
            for r in (_obj(x, "rule") for x in _list(driver.get("rules", []), "rules"))
            if isinstance(r.get("id"), str)
        }
        bases = _obj(run.get("originalUriBaseIds", {}), f"runs[{i}].originalUriBaseIds")
        for j, res_any in enumerate(_list(run.get("results", []), f"runs[{i}].results")):
            res = _obj(res_any, f"runs[{i}].results[{j}]")
            rule_id = _str(res.get("ruleId"))
            if not rule_id:
                raise IngestError(f"runs[{i}].results[{j}].ruleId missing")
            rule = rules.get(rule_id, {})
            location, snippet = _location(res, bases, files, f"runs[{i}].results[{j}]", warnings)
            key = f"{tool}\0{rule_id}\0{_split(location)[0]}\0"
            key += _identity(res, location, snippet, profile)
            # Same key twice (Semgrep's placeholder fingerprint, one file): number them in SARIF
            # order. The first keeps the plain hash, so IDs from before this change don't move.
            n = seen[key] = seen.get(key, -1) + 1
            if n:
                key += f"\0{n}"
            finding_id = "f-" + hashlib.sha256(key.encode()).hexdigest()[:20]
            message = _str(_obj(res.get("message", {}), "message").get("text")) or rule_id
            findings.append(
                Finding(
                    finding_id=finding_id,
                    source_tool=tool,
                    assessment_id=assessment_id,
                    title=message,
                    category=_cwe(rule, profile, prefer_cwes),
                    location=location,
                    severity=_severity(rule, res),
                    confidence=DEFAULT_CONFIDENCE,
                    evidence_refs=[f"raw:sha256:{raw_sha}#run/{i}/result/{j}"],
                    reproduction=None,
                )
            )
    return IngestResult(raw_sha256=raw_sha, findings=findings, warnings=warnings)
