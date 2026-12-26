"""autosp-java.lock: Java dependencies pinned by sha256 (Task 303, D-302; follows D-048).

Neither pom.xml nor Maven records hashes, so autosp reads its own small file, made by the operator
with `python -m autosp java-lock` and reviewed by a person:

    # autosp-java-lock v1
    org.postgresql:postgresql:42.7.4:jar sha256=<64 hex> scope=runtime

One jar per line, sorted; `group:artifact:version:jar[:classifier]`, then `sha256=` and `scope=`
(compile, runtime, test, provided, processor). Lines starting with `#` are comments. Everything
is checked before anything is fetched, and every problem is named, not just the first. autosp
renders each jar's URL on Maven Central itself; a URL in the file is refused.

The hashes are the ones autosp recorded when the operator made the lock, never the publisher's:
Maven Central asks publishers for md5 and sha1 only.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from autosp.deps import DepsError
from autosp.java.images import _child, _local, read_pom

LOCK_NAME = "autosp-java.lock"
HEADER = "# autosp-java-lock v1"
CENTRAL = "https://repo1.maven.org/maven2/"
SCOPES = ("compile", "runtime", "test", "provided", "processor")
MAX_JARS = 2000
LOCK_FIX = "make it with: python -m autosp java-lock --repo <path>, review it, and keep it"
_PART = r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?"
_GROUP = re.compile(_PART)
_ARTIFACT = re.compile(_PART)
_CLASSIFIER = re.compile(_PART)
_VERSION = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.+-]*[A-Za-z0-9_])?")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROPERTY = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")
# Build files of other tools, refused by name: autosp reads Maven-layout repos with this lock.
GRADLE_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")


@dataclass(frozen=True)
class Jar:
    group: str
    artifact: str
    version: str
    classifier: str
    sha256: str
    scope: str

    @property
    def coords(self) -> str:
        tail = f":{self.classifier}" if self.classifier else ""
        return f"{self.group}:{self.artifact}:{self.version}:jar{tail}"

    @property
    def key(self) -> tuple[str, str, str]:
        """One artifact: a second version of it is refused."""
        return (self.group, self.artifact, self.classifier)

    @property
    def file_name(self) -> str:
        tail = f"-{self.classifier}" if self.classifier else ""
        return f"{self.artifact}-{self.version}{tail}.jar"

    @property
    def url(self) -> str:
        """Rendered by autosp from the coordinates, never read from a file."""
        group_path = self.group.replace(".", "/")
        return f"{CENTRAL}{group_path}/{self.artifact}/{self.version}/{self.file_name}"

    def render(self) -> str:
        return f"{self.coords} sha256={self.sha256} scope={self.scope}"


@dataclass(frozen=True)
class JavaLock:
    path: str
    sha256: str  # of the lock file itself
    jars: tuple[Jar, ...]


def check_version(version: str) -> str | None:
    """Why a version is not an exact release, or None. Ranges, SNAPSHOT, LATEST and RELEASE
    resolve to whatever the repository holds that day."""
    if not _VERSION.fullmatch(version) or ".." in version:
        return f"version {version!r} is not an exact version"
    if "snapshot" in version.lower():
        return f"version {version!r} is a SNAPSHOT, which changes without a new version"
    if version.upper() in ("LATEST", "RELEASE"):
        return f"version {version!r} names whatever is newest, not one version"
    return None


def parse_line(line: str) -> tuple[Jar | None, list[str]]:
    """One lock line: the jar, or None with every problem found on it."""
    problems: list[str] = []
    if "://" in line:
        return None, [f"{line[:80]!r}: a URL; autosp renders Maven Central URLs itself"]
    fields = line.split()
    coords, rest = fields[0], fields[1:]
    parts = coords.split(":")
    if len(parts) not in (4, 5) or parts[3] != "jar":
        return None, [f"{coords!r}: not group:artifact:version:jar[:classifier]"]
    group, artifact, version = parts[0], parts[1], parts[2]
    classifier = parts[4] if len(parts) == 5 else ""
    if not _GROUP.fullmatch(group) or ".." in group:
        problems.append(f"{coords}: invalid group {group!r}")
    if not _ARTIFACT.fullmatch(artifact) or ".." in artifact:
        problems.append(f"{coords}: invalid artifact {artifact!r}")
    if len(parts) == 5 and (not _CLASSIFIER.fullmatch(classifier) or ".." in classifier):
        problems.append(f"{coords}: invalid classifier {classifier!r}")
    if (why := check_version(version)) is not None:
        problems.append(f"{coords}: {why}")
    values: dict[str, str] = {}
    for field in rest:
        key, sep, value = field.partition("=")
        if not sep or key not in ("sha256", "scope"):
            problems.append(f"{coords}: unknown field {field[:40]!r}")
        elif key in values:
            problems.append(f"{coords}: {key} given twice")
        else:
            values[key] = value
    sha = values.get("sha256")
    if sha is None:
        problems.append(f"{coords}: no sha256 (every jar needs one)")
    elif not _SHA256.fullmatch(sha):
        problems.append(f"{coords}: sha256 must be 64 lower-case hex characters")
    scope = values.get("scope")
    if scope not in SCOPES:
        problems.append(f"{coords}: scope {scope!r} is not one of {', '.join(SCOPES)}")
    if problems or sha is None or scope is None:
        return None, problems
    return Jar(group, artifact, version, classifier, sha, scope), []


def check_lock(name: str, raw: bytes) -> JavaLock:
    """The lock's own checks on its bytes, every problem named."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DepsError(f"{name} is not UTF-8: {exc}", LOCK_FIX) from exc
    lines = text.splitlines()
    if not lines or lines[0].strip() != HEADER:
        raise DepsError(f"{name}: the first line must be {HEADER!r}", LOCK_FIX)
    problems: list[str] = []
    jars: list[Jar] = []
    for raw_line in lines[1:]:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        jar, found = parse_line(line)
        problems += found
        if jar is not None:
            jars.append(jar)
    seen: dict[tuple[str, str, str], Jar] = {}
    for jar in jars:
        other = seen.setdefault(jar.key, jar)
        if other is jar:
            continue
        if other.version == jar.version:
            problems.append(f"{jar.coords}: listed twice")
        else:
            name_ = ":".join(p for p in jar.key if p)
            problems.append(f"{name_}: two versions ({other.version} and {jar.version})")
    if [j.coords for j in jars] != sorted(j.coords for j in jars):
        problems.append("lines are not sorted by coordinates")
    if len(jars) > MAX_JARS:
        problems.append(f"{len(jars)} jars; autosp installs at most {MAX_JARS}")
    if problems:
        raise DepsError(
            f"{name}: {len(problems)} problem(s):\n  " + "\n  ".join(problems), LOCK_FIX
        )
    return JavaLock(name, hashlib.sha256(raw).hexdigest(), tuple(jars))


def render_lock(jars: list[Jar], comment: str) -> str:
    """The file `java-lock` writes: header, one comment line, sorted jars."""
    body = sorted(j.render() for j in jars)
    return "\n".join([HEADER, f"# {comment}", *body]) + "\n"


def refuse_other_builds(repo: Path) -> None:
    """Gradle repos are refused by name in v1 (tasks/303: a gradle.lockfile has no hashes or
    scopes autosp can map yet); a Maven repo needs its pom.xml."""
    gradle = [n for n in (*GRADLE_FILES, "gradle.lockfile") if (repo / n).is_file()]
    if gradle and not (repo / "pom.xml").is_file():
        raise DepsError(
            f"found {', '.join(gradle)}: autosp reads Maven repos (pom.xml) only for now",
            "Gradle repos are out of v1 (tasks/300, Scope); a later task reads gradle.lockfile",
        )
    if not (repo / "pom.xml").is_file():
        raise DepsError("no pom.xml: autosp reads single-module Maven repos", LOCK_FIX)


def _text(node: ET.Element | None, name: str) -> str:
    found = _child(node, name)
    return (found.text or "").strip() if found is not None else ""


def pom_dependencies(repo: Path) -> list[tuple[str, str, str]]:
    """(group, artifact, scope) of each direct dependency in pom.xml's <dependencies>; problems
    autosp can't accept (system scope, a path, unresolvable names) are raised together."""
    root = read_pom(repo)
    if root is None:
        return []
    props_node = _child(root, "properties")
    entries: list[ET.Element] = list(props_node) if props_node is not None else []
    props = {_local(p.tag): (p.text or "").strip() for p in entries}
    parent = _child(root, "parent")
    group = _text(root, "groupId") or _text(parent, "groupId")
    version = _text(root, "version") or _text(parent, "version")
    known = {
        **props,
        "project.groupId": group,
        "pom.groupId": group,
        "project.version": version,
        "pom.version": version,
        "project.artifactId": _text(root, "artifactId"),
    }

    def resolve(value: str) -> str | None:
        for _ in range(5):
            if (m := _PROPERTY.search(value)) is None:
                return value
            if not known.get(m[1]):
                return None
            value = value[: m.start()] + known[m[1]] + value[m.end() :]
        return None if "${" in value else value

    problems: list[str] = []
    out: list[tuple[str, str, str]] = []
    deps = _child(root, "dependencies")
    for dep in deps if deps is not None else []:
        if _local(dep.tag) != "dependency":
            continue
        raw_group, raw_artifact = _text(dep, "groupId"), _text(dep, "artifactId")
        scope = _text(dep, "scope") or "compile"
        dep_type = _text(dep, "type") or "jar"
        name = f"{raw_group}:{raw_artifact}"
        if scope == "system" or _child(dep, "systemPath") is not None:
            problems.append(
                f"{name}: a system-scope jar from a path; autosp fetches from Maven Central only"
            )
            continue
        if scope == "import" or dep_type == "pom":
            continue  # no jar of its own
        g, a = resolve(raw_group), resolve(raw_artifact)
        if g is None or a is None:
            problems.append(f"{name}: names a property pom.xml doesn't define")
            continue
        out.append((g, a, scope))
    if problems:
        raise DepsError(
            f"pom.xml: {len(problems)} problem(s):\n  " + "\n  ".join(problems),
            "use dependencies from Maven Central with plain names",
        )
    return out


def read_lock(repo: Path) -> JavaLock:
    """The repo's lock, checked, and checked against pom.xml: a direct dependency the lock
    doesn't list makes it stale."""
    refuse_other_builds(repo)
    path = repo / LOCK_NAME
    if not path.is_file():
        raise DepsError(f"no {LOCK_NAME}: autosp installs Java dependencies from it only", LOCK_FIX)
    lock = check_lock(LOCK_NAME, path.read_bytes())
    listed = {(j.group, j.artifact) for j in lock.jars}
    missing = sorted(f"{g}:{a}" for g, a, _ in pom_dependencies(repo) if (g, a) not in listed)
    if missing:
        raise DepsError(
            f"{LOCK_NAME} is stale: pom.xml's direct dependencies {', '.join(missing)} are not "
            "in it",
            LOCK_FIX,
        )
    return lock
