"""Dependency (SCA) findings from osv-scanner JSON output (Task 017).

Only the fields needed for a deterministic upgrade are read. Untrusted text is kept as data.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.ingest.sarif import IngestError
from autosp.models import Finding

SCA_CATEGORY = "SCA"
MAX_BYTES = 20 * 1024 * 1024
VERSION_RANGES = frozenset({"ECOSYSTEM", "SEMVER"})  # GIT ranges carry commit hashes, not versions


@dataclass(frozen=True)
class ScaFinding:
    finding_id: str
    package: str  # distribution name as pinned
    current_version: str
    fixed_versions: tuple[str, ...]  # versions the advisory lists as fixed
    advisory_ids: tuple[str, ...]
    manifest: str  # e.g. "requirements.txt"
    import_names: tuple[str, ...]  # module names tests would import


def default_import_name(package: str) -> str:
    return package.lower().replace("-", "_").replace(".", "_")


def _manifest_path(raw_path: str, repo: Path | None) -> str:
    """osv-scanner reports the path it scanned, often absolute. Map it onto the repo: the longest
    suffix that exists there, else the file name (the upgrade planner refuses unknown files)."""
    path = PurePosixPath(raw_path.replace("\\", "/"))
    if not path.is_absolute():
        return path.as_posix()
    parts = path.parts[1:]
    if repo is not None:
        for i in range(len(parts)):
            candidate = PurePosixPath(*parts[i:])
            if (repo / candidate).is_file():
                return candidate.as_posix()
    return path.name


def _alias_groups(pkg_entry: dict[str, Any]) -> list[list[dict[str, Any]]]:
    """Vulnerabilities grouped so aliases (PYSEC/GHSA/CVE for one issue) become one finding."""
    vulns = [v for v in pkg_entry.get("vulnerabilities") or [] if isinstance(v, dict)]
    links: list[set[str]] = [
        {str(i) for i in g.get("ids") or []} for g in pkg_entry.get("groups") or []
    ]
    groups: list[tuple[set[str], list[dict[str, Any]]]] = []
    for v in vulns:
        ids = {str(v.get("id", "")), *map(str, v.get("aliases") or [])} - {""}
        for link in links:
            if ids & link:
                ids |= link
        joined = [g for g in groups if g[0] & ids]
        members = [v]
        for g in joined:
            ids |= g[0]
            members = g[1] + members
            groups.remove(g)
        groups.append((ids, members))
    return [members for _, members in groups]


def parse_osv(
    raw: bytes, assessment_id: str, repo: Path | None = None
) -> list[tuple[Finding, ScaFinding]]:
    if len(raw) > MAX_BYTES:
        raise IngestError("payload too large")
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IngestError(f"invalid JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise IngestError("missing results array")
    out: list[tuple[Finding, ScaFinding]] = []
    for result in doc["results"]:
        manifest = _manifest_path(str((result.get("source") or {}).get("path", "")), repo)
        for pkg_entry in result.get("packages") or []:
            pkg: dict[str, Any] = pkg_entry.get("package") or {}
            if pkg.get("ecosystem") != "PyPI":
                continue
            name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
            if not name or not version:
                raise IngestError("package without name or version")
            for members in _alias_groups(pkg_entry):
                fixed = sorted(
                    {
                        str(ev["fixed"])
                        for vuln in members
                        for aff in vuln.get("affected") or []
                        for rng in aff.get("ranges") or []
                        if rng.get("type", "ECOSYSTEM") in VERSION_RANGES
                        for ev in rng.get("events") or []
                        if isinstance(ev, dict) and "fixed" in ev
                    }
                )
                ids: list[str] = []
                for vuln in members:
                    for i in (str(vuln.get("id", "")), *map(str, vuln.get("aliases") or [])):
                        if i and i not in ids:
                            ids.append(i)
                key = f"osv\0{manifest}\0{name}\0{version}\0{ids[0]}"
                fid = "f-" + hashlib.sha256(key.encode()).hexdigest()[:20]
                sca = ScaFinding(
                    finding_id=fid,
                    package=name,
                    current_version=version,
                    fixed_versions=tuple(fixed),
                    advisory_ids=tuple(ids),
                    manifest=manifest,
                    import_names=(default_import_name(name),),
                )
                finding = Finding(
                    finding_id=fid,
                    source_tool="osv-scanner",
                    assessment_id=assessment_id,
                    title=f"{name}=={version} affected by {', '.join(sca.advisory_ids)}",
                    category=SCA_CATEGORY,
                    location=manifest,
                    severity="high",
                    confidence=0.5,
                    reproduction=f"static: {name}=={version} pinned in {manifest}",
                )
                out.append((finding, sca))
    return out
