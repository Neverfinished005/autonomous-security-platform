"""`python -m autosp java-lock`: make autosp-java.lock from a repo's pom.xml (Task 303, D-302).

Run by the operator, never during a job; a person reviews the file and keeps it. Three steps:

1. Checks in code on pom.xml: one module, no system-scope or path jars, no repository but Maven
   Central, no DOCTYPE.
2. autosp's LockGen (docker/java-test/autosp/lockgen/) runs in the networked relock sandbox
   (D-052, widened by D-302) with a workspace holding only a copy of pom.xml. It runs Maven's
   model builder and resolver as libraries: no Maven, no plugin, no build extension. It downloads
   poms only and prints the coordinates and scope of every jar.
3. autosp downloads each jar and its `.sha1` from Maven Central in the fetch sandbox, checks the
   sha1, computes the sha256 itself, and writes the lock.

Central asks publishers for md5 and sha1, not sha256, so this first download is trusted at that
moment, by a person, on purpose. The lock says "hashes recorded by autosp on <date>", never that
they were checked against the publisher's sha256.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import shutil
from collections.abc import Callable
from pathlib import Path

from autosp.deps import DepsError
from autosp.java.images import AUTOSP_DIR, _child, _local, read_pom, repo_java
from autosp.java.lock import (
    LOCK_NAME,
    MAX_JARS,
    Jar,
    check_lock,
    parse_line,
    pom_dependencies,
    refuse_other_builds,
    render_lock,
)
from autosp.java.maven import downloaded
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox.docker_runner import run_fetch, run_relock

Runner = Callable[[SandboxSpec], SandboxResult]

LOCKGEN_TIMEOUT_S = 600.0
CENTRAL_URLS = frozenset({"https://repo1.maven.org/maven2", "https://repo.maven.apache.org/maven2"})
LOCKGEN_COMMAND = (
    "java", "-XX:+UseSerialGC", "-Xmx512m", "-Dfile.encoding=UTF-8",
    "-cp", f"{AUTOSP_DIR}/lockgen-classes:{AUTOSP_DIR}/mvnlib/*",
    "autosp.java.lockgen.LockGen", "/workspace/pom.xml", "/tmp/m2",
)  # fmt: skip
_JAR = re.compile(r"^AUTOSP-JAR (\S+) scope=(\S+)\s*$", re.M)
_ERROR = re.compile(r"^AUTOSP-ERROR (.*)$", re.M)
_SHA1 = re.compile(r"[0-9a-f]{40}")


def check_pom(repo: Path) -> None:
    """Everything refused before any network run, every problem named."""
    refuse_other_builds(repo)
    root = read_pom(repo)
    if root is None:  # refuse_other_builds made sure it exists
        raise DepsError("no pom.xml")
    problems: list[str] = []
    modules = _child(root, "modules")
    if modules is not None and any(_local(m.tag) == "module" for m in modules):
        problems.append("<modules>: a multi-module build; autosp reads single-module repos")
    for section in ("repositories", "pluginRepositories"):
        node = _child(root, section)
        for repo_node in node if node is not None else []:
            url_node = _child(repo_node, "url")
            url = (url_node.text or "").strip().rstrip("/") if url_node is not None else ""
            if url not in CENTRAL_URLS:
                problems.append(f"<{section}> names {url[:100]!r}; autosp uses Maven Central only")
    try:
        pom_dependencies(repo)
    except DepsError as exc:
        problems.append(str(exc))
    if problems:
        raise DepsError(
            f"pom.xml: {len(problems)} problem(s):\n  " + "\n  ".join(problems),
            "autosp locks single-module Maven repos whose jars all come from Maven Central",
        )


def list_jars(repo: Path, image: str, relocker: Runner) -> list[tuple[str, str]]:
    """(coords, scope) of every jar, from LockGen in the relock sandbox, given only pom.xml."""
    with job_workspace(prefix="autosp-javalock-") as ws:
        shutil.copyfile(repo / "pom.xml", ws / "pom.xml")
        readable_by_sandbox(ws)
        result = relocker(
            SandboxSpec(
                image=image,
                command=LOCKGEN_COMMAND,
                workspace=ws,
                env=(("HOME", "/tmp"),),
                memory="1g",
                tmpfs_size="512m",
                timeout_s=LOCKGEN_TIMEOUT_S,
            )
        )
    out = (result.stdout or "") + (result.stderr or "")
    if (m := _ERROR.search(out)) is not None:
        raise DepsError(f"resolving pom.xml's dependencies failed: {m[1][:400]}")
    if result.timed_out or result.exit_code != 0:
        how = "timed out" if result.timed_out else f"exit {result.exit_code}"
        raise DepsError(f"resolving pom.xml's dependencies failed ({how}): {out[-400:]}")
    return [(c, s) for c, s in _JAR.findall(out)]


def make_lock(
    repo: Path,
    *,
    relocker: Runner = run_relock,
    fetcher: Runner = run_fetch,
    today: dt.date | None = None,
    image: str | None = None,
) -> str:
    """The lock's text. Nothing is written here."""
    check_pom(repo)
    if image is None:
        from autosp.java.images import java_image_tag, load_java_images

        image = java_image_tag(load_java_images()[repo_java(repo)])
    found = list_jars(repo, image, relocker)
    problems: list[str] = []
    pending: list[Jar] = []
    for coords, scope in found:
        jar, why = parse_line(f"{coords} sha256={'0' * 64} scope={scope}")
        problems += why
        if jar is not None:
            pending.append(jar)
    if len(pending) > MAX_JARS:
        problems.append(f"{len(pending)} jars; autosp installs at most {MAX_JARS}")
    if problems:
        raise DepsError(
            f"pom.xml's dependencies: {len(problems)} problem(s):\n  " + "\n  ".join(problems)
        )
    jars: list[Jar] = []
    if pending:
        urls = [u for j in pending for u in (j.url, j.url + ".sha1")]
        with downloaded(urls, fetcher) as files:
            for i, jar in enumerate(pending):
                data, sha1_file = files[2 * i], files[2 * i + 1]
                published = sha1_file.read_text("ascii", "replace").split()
                if not published or not _SHA1.fullmatch(published[0].lower()):
                    raise DepsError(f"{jar.coords}: Maven Central's .sha1 can't be read")
                body = data.read_bytes()
                if hashlib.sha1(body).hexdigest() != published[0].lower():  # noqa: S324
                    raise DepsError(
                        f"{jar.coords}: the downloaded jar does not match Maven Central's sha1"
                    )
                sha256 = hashlib.sha256(body).hexdigest()
                jars.append(Jar(jar.group, jar.artifact, jar.version, jar.classifier, sha256,
                                jar.scope))  # fmt: skip
    day = (today or dt.date.today()).isoformat()
    text = render_lock(
        jars,
        f"hashes recorded by autosp on {day} from Maven Central files whose sha1 matched the "
        ".sha1 Central publishes; not the publisher's sha256. Review before keeping.",
    )
    check_lock(LOCK_NAME, text.encode())  # what was written must read back
    return text
