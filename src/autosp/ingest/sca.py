"""Dependency (SCA) findings from osv-scanner JSON output (Task 017).

Only the fields needed for a deterministic upgrade are read. Untrusted text is kept as data.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from autosp.ingest.sarif import IngestError
from autosp.models import Finding

SCA_CATEGORY = "SCA"
MAX_BYTES = 20 * 1024 * 1024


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


def parse_osv(raw: bytes, assessment_id: str) -> list[tuple[Finding, ScaFinding]]:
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
        manifest = str((result.get("source") or {}).get("path", ""))
        for pkg_entry in result.get("packages") or []:
            pkg: dict[str, Any] = pkg_entry.get("package") or {}
            if pkg.get("ecosystem") != "PyPI":
                continue
            name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
            if not name or not version:
                raise IngestError("package without name or version")
            for vuln in pkg_entry.get("vulnerabilities") or []:
                fixed = sorted(
                    {
                        str(ev["fixed"])
                        for aff in vuln.get("affected") or []
                        for rng in aff.get("ranges") or []
                        for ev in rng.get("events") or []
                        if isinstance(ev, dict) and "fixed" in ev
                    }
                )
                ids = (str(vuln.get("id", "")), *map(str, vuln.get("aliases") or []))
                key = f"osv\0{manifest}\0{name}\0{version}\0{ids[0]}"
                fid = "f-" + hashlib.sha256(key.encode()).hexdigest()[:20]
                sca = ScaFinding(
                    finding_id=fid,
                    package=name,
                    current_version=version,
                    fixed_versions=tuple(fixed),
                    advisory_ids=tuple(i for i in ids if i),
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
