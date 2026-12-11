"""SARIF 2.1.0 -> normalized Finding objects (Task 002).

Pure parsing: no network, no subprocess. All scanner text is stored verbatim as data and is never
interpreted. Each finding keeps a reference back to the immutable raw payload by SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from autosp.ingest.profiles import Profile, select_profile
from autosp.models import Finding

MAX_SARIF_BYTES = 20 * 1024 * 1024
SUPPORTED_VERSION = "2.1.0"
DEFAULT_CONFIDENCE = 0.5  # never derived from severity

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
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


def _cwe(rule: dict[str, Any], profile: Profile) -> str:
    props = _obj(rule.get("properties", {}), "rule.properties")
    candidates: list[Any] = []
    for key in profile.cwe_property_keys:
        value = props.get(key)
        candidates.extend(value if isinstance(value, list) else [value])
    candidates.extend(props.get("tags", []) or [])
    for item in candidates:
        if isinstance(item, str) and (m := _CWE_RE.search(item)):
            return f"CWE-{int(m.group(1))}"  # normalizes CodeQL's zero-padded "cwe-089"
    return "unknown"


def _location(result: dict[str, Any]) -> tuple[str, str]:
    """Return ("path:line", snippet)."""
    locations = result.get("locations") or []
    if not isinstance(locations, list) or not locations:
        return "<none>", ""
    phys = _obj(_obj(locations[0], "location").get("physicalLocation", {}), "physicalLocation")
    uri = _str(_obj(phys.get("artifactLocation", {}), "artifactLocation").get("uri")) or "<none>"
    region = _obj(phys.get("region", {}), "region")
    line = region.get("startLine")
    snippet = _str(_obj(region.get("snippet", {}), "snippet").get("text")) or ""
    return (f"{uri}:{line}" if isinstance(line, int) else uri), snippet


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


def parse_sarif(raw: bytes, assessment_id: str) -> IngestResult:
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
        for j, res_any in enumerate(_list(run.get("results", []), f"runs[{i}].results")):
            res = _obj(res_any, f"runs[{i}].results[{j}]")
            rule_id = _str(res.get("ruleId"))
            if not rule_id:
                raise IngestError(f"runs[{i}].results[{j}].ruleId missing")
            rule = rules.get(rule_id, {})
            location, snippet = _location(res)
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
                    category=_cwe(rule, profile),
                    location=location,
                    severity=_severity(rule, res),
                    confidence=DEFAULT_CONFIDENCE,
                    evidence_refs=[f"raw:sha256:{raw_sha}#run/{i}/result/{j}"],
                    reproduction=None,
                )
            )
    return IngestResult(raw_sha256=raw_sha, findings=findings, warnings=warnings)
