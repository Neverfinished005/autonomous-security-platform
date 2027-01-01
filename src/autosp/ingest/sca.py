"""Dependency (SCA) findings from osv-scanner JSON output (Task 017, Task 030).

One finding per (manifest, package, pinned version), carrying every advisory reported for it with
its affected version ranges, so no advisory can be hidden behind a "duplicate" of another one and
the planner can pick one version that clears them all. Untrusted text is kept as data.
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
class VersionRange:
    """One affected span: introduced <= v < fixed (or <= last_affected); None = unbounded."""

    introduced: str | None
    fixed: str | None = None
    last_affected: str | None = None


@dataclass(frozen=True)
class Advisory:
    ids: tuple[str, ...]  # the id and its aliases (one issue)
    ranges: tuple[VersionRange, ...]  # ECOSYSTEM/SEMVER ranges only

    @property
    def label(self) -> str:
        for prefix in ("CVE-", "GHSA-"):
            hits = sorted(i for i in self.ids if i.startswith(prefix))
            if hits:
                return hits[0]
        return self.ids[0]

    @property
    def fixed_versions(self) -> tuple[str, ...]:
        return tuple(sorted({r.fixed for r in self.ranges if r.fixed}))


@dataclass(frozen=True)
class ScaFinding:
    finding_id: str
    package: str  # distribution name as pinned
    current_version: str
    fixed_versions: tuple[str, ...]  # every fixed version listed by any of the advisories
    advisory_ids: tuple[str, ...]  # every id and alias of every advisory
    manifest: str  # e.g. "requirements.txt"
    import_names: tuple[str, ...]  # module names tests would import
    advisories: tuple[Advisory, ...] = ()  # grouped per issue, with ranges (Task 030)
    ecosystem: str = "PyPI"  # "npm" for a JavaScript repo (Task 102, D-108)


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


def _ranges(events: list[Any]) -> list[VersionRange]:
    """OSV range events, in order: "introduced" opens a span; "fixed"/"last_affected" closes it."""
    spans: list[VersionRange] = []
    start: str | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            if start is not None:
                spans.append(VersionRange(start))
            start = str(ev["introduced"])
        elif "fixed" in ev and start is not None:
            spans.append(VersionRange(start, fixed=str(ev["fixed"])))
            start = None
        elif "last_affected" in ev and start is not None:
            spans.append(VersionRange(start, last_affected=str(ev["last_affected"])))
            start = None
    if start is not None:
        spans.append(VersionRange(start))  # affected from `start` with no known fix
    return spans


def _advisory(members: list[dict[str, Any]], only: str | None = None) -> Advisory:
    """only: read ranges just from the `affected` entry for this package (npm advisories also
    list lodash-es, lodash.template and so on, with their own ranges)."""
    ids: list[str] = []
    ranges: list[VersionRange] = []
    for vuln in members:
        for i in (str(vuln.get("id", "")), *map(str, vuln.get("aliases") or [])):
            if i and i not in ids:
                ids.append(i)
        for aff in vuln.get("affected") or []:
            if only is not None and (aff.get("package") or {}).get("name") != only:
                continue
            for rng in aff.get("ranges") or []:
                if rng.get("type", "ECOSYSTEM") in VERSION_RANGES:
                    for span in _ranges(rng.get("events") or []):
                        if span not in ranges:
                            ranges.append(span)
    return Advisory(tuple(ids), tuple(ranges))


def parse_osv(
    raw: bytes, assessment_id: str, repo: Path | None = None, ecosystem: str = "PyPI"
) -> list[tuple[Finding, ScaFinding]]:
    """ecosystem: the one kept, "PyPI", "npm" or "Packagist" (the repo's language decides)."""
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
            if pkg.get("ecosystem") != ecosystem:
                continue
            name, version = str(pkg.get("name", "")), str(pkg.get("version", ""))
            if not name or not version:
                raise IngestError("package without name or version")
            npm = ecosystem != "PyPI"  # npm and Packagist: names as written
            advisories = tuple(
                _advisory(members, name if npm else None) for members in _alias_groups(pkg_entry)
            )
            if not advisories:
                continue
            all_ids = tuple(i for a in advisories for i in a.ids)
            key = "\x00".join(("osv", manifest, name, version))
            fid = "f-" + hashlib.sha256(key.encode()).hexdigest()[:20]
            sca = ScaFinding(
                finding_id=fid,
                package=name,
                current_version=version,
                fixed_versions=tuple(sorted({v for a in advisories for v in a.fixed_versions})),
                advisory_ids=all_ids,
                manifest=manifest,
                import_names=(name if npm else default_import_name(name),),
                advisories=advisories,
                ecosystem=ecosystem,
            )
            pin = f"{name}@{version}" if npm else f"{name}=={version}"
            labels = ", ".join(a.label for a in advisories)
            plural = "advisory" if len(advisories) == 1 else "advisories"
            finding = Finding(
                finding_id=fid,
                source_tool="osv-scanner",
                assessment_id=assessment_id,
                title=f"{pin} affected by {len(advisories)} {plural}: {labels}",
                category=SCA_CATEGORY,
                location=manifest,
                severity="high",
                confidence=0.5,
                reproduction=f"static: {pin} pinned in {manifest}",
            )
            out.append((finding, sca))
    return out
