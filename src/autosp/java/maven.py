"""Java dependencies through a hash-checked jar cache (Task 303, D-302; follows D-048).

autosp-java.lock (autosp.java.lock) is checked before anything is fetched. Then D-048's three
steps: fetch (the autosp-python image under run_fetch, given only the URL list autosp rendered),
"unpack", which for Java only copies each jar as it is into a per-run folder (jars are never
extracted), and the tests, with that folder mounted read-only at /deps and network none.

/deps holds `jars/<group>/<artifact>-<version>[-<classifier>].jar` and `classpath.txt`, one
"<scope> <path>" line per jar, which autosp's launcher reads: main code compiles against compile
and provided jars, tests compile and run with compile, provided, runtime and test jars, as Maven
does. Processor jars are never on a classpath: annotation processors don't run (D-301).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from autosp.deps import DepsError, WheelCache
from autosp.java import fetch as fetch_script
from autosp.java.lock import Jar, JavaLock, read_lock
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import DEPS_PREFIX, DEPS_TARGET, run_fetch
from autosp.testplan import DEFAULT_PYTHON, TestPlan, image_tag, load_images

Runner = Callable[[SandboxSpec], SandboxResult]

MAX_BYTES = 1 << 30
FETCH_TIMEOUT_S = 600.0  # tasks/303: 10 minutes for the whole download


def jar_cache(root: Path | None = None) -> WheelCache:
    """The jar cache: ~/.cache/autosp/jars (or $AUTOSP_JAR_CACHE), keyed by sha256."""
    return WheelCache(root, suffix=".jar", env="AUTOSP_JAR_CACHE", name="jars")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@contextmanager
def downloaded(urls: list[str], fetcher: Runner) -> Iterator[list[Path]]:
    """Fetch each URL in the networked sandbox, which sees nothing but the list. The files are
    yielded in the order given, for the caller to hash; they are deleted after the block."""
    with job_workspace(prefix="autosp-fetch-") as ws:
        names = [f"{i}.jar.sha1" if u.endswith(".sha1") else f"{i}.jar" for i, u in enumerate(urls)]
        lines = [f"{n} {u}" for n, u in zip(names, urls, strict=True)]
        (ws / "urls.txt").write_text("\n".join(lines) + "\n", "utf-8", newline="\n")
        (ws / "out").mkdir()
        readable_by_sandbox(ws)
        (ws / "out").chmod(0o777)  # the sandbox user writes here
        result = fetcher(
            SandboxSpec(
                image=image_tag(load_images()[DEFAULT_PYTHON]),
                command=("python", "-I", "-c", Path(fetch_script.__file__).read_text("utf-8")),
                workspace=ws,
                workspace_writable=True,
                env=(("HOME", "/tmp"), ("PYTHONDONTWRITEBYTECODE", "1")),
                memory="1g",
                tmpfs_size="64m",
                timeout_s=FETCH_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            how = "timed out" if result.timed_out else f"exit {result.exit_code}"
            output = (result.stderr or "") + (result.stdout or "")
            raise DepsError(f"downloading jars from Maven Central failed ({how}): {output[-400:]}")
        files = [ws / "out" / n for n in names]
        total = 0
        for url, f in zip(urls, files, strict=True):
            if not f.is_file():
                raise DepsError(f"{url}: not downloaded")
            total += f.stat().st_size
            if total > MAX_BYTES:
                raise DepsError("more than 1 GiB of jars")
        yield files


def fetch(lock: JavaLock, cache: WheelCache, fetcher: Runner = run_fetch) -> None:
    """Download the jars the cache doesn't hold; every file is re-hashed here before keeping."""
    with job_workspace(prefix="autosp-have-") as have:
        wanted = {j.sha256: j for j in lock.jars}
        missing = [j for sha, j in sorted(wanted.items()) if not cache.copy_out(sha, have)]
    if not missing:
        return
    with downloaded([j.url for j in missing], fetcher) as files:
        for jar, f in zip(missing, files, strict=True):
            if _sha256(f) != jar.sha256:
                raise DepsError(
                    f"{jar.coords}: the downloaded jar does not match the lock's sha256",
                    "if the lock is right, Maven Central served other bytes: stop and report it",
                )
            named = f.with_name(jar.file_name)
            f.rename(named)
            cache.put(named, jar.sha256)


def classpath_lines(jars: tuple[Jar, ...] | list[Jar]) -> list[str]:
    return [
        f"{j.scope} {DEPS_TARGET}/jars/{j.group}/{j.file_name}" for j in sorted(jars, key=_order)
    ]


def _order(jar: Jar) -> tuple[str, str]:
    return (jar.coords, jar.scope)


def unpack(lock: JavaLock, cache: WheelCache, dest: Path) -> None:
    """Copy every jar, as it is, into dest/jars, and write dest/classpath.txt. No container:
    nothing is extracted or read, only copied and re-hashed."""
    for jar in lock.jars:
        folder = dest / "jars" / jar.group
        folder.mkdir(parents=True, exist_ok=True)
        got = cache.copy_out(jar.sha256, folder)
        if got is None:
            raise DepsError(
                f"{jar.coords}: cached jar failed its hash check; run again to re-fetch"
            )
        if got.name != jar.file_name:
            got.rename(folder / jar.file_name)
    (dest / "classpath.txt").write_text(
        "\n".join(classpath_lines(lock.jars)) + "\n", "utf-8", newline="\n"
    )
    readable_by_sandbox(dest)


@contextmanager
def prepared(
    repo: Path,
    plan: TestPlan,
    *,
    runner: Runner = sandbox_run,
    fetcher: Runner = run_fetch,
    cache: WheelCache | None = None,
) -> Iterator[tuple[TestPlan, dict[str, Any] | None]]:
    """The plan with its jar folder for the length of the block (none when off)."""
    del runner  # no container is needed to copy jars
    if not plan.dependencies:
        yield plan, None
        return
    lock = read_lock(repo)
    cache = cache or jar_cache()
    fetch(lock, cache, fetcher)
    with job_workspace(prefix=DEPS_PREFIX) as dest:
        unpack(lock, cache, dest)
        record = {
            "sources": [{"path": lock.path, "sha256": lock.sha256}],
            "java": plan.java,
            "jars": [{"coords": j.coords, "scope": j.scope, "sha256": j.sha256} for j in lock.jars],
            "hashes": "recorded by autosp when the operator made the lock, not the publisher's",
        }
        yield replace(plan, deps_dir=str(dest)), record
