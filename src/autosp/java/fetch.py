"""Download Java jars from Maven Central (Task 303, D-302; D-048's fetch step).

Runs inside the autosp-python image under docker_runner.run_fetch, the one kind of run with
internet (`python -I -c` with this file's text). It never sees the repo: /workspace/urls.txt holds
"<out name> <url>" lines autosp rendered from the lock. Only Maven Central URLs are fetched, no
redirects are followed, and the host re-hashes every file afterwards. Standard library only;
imports nothing from autosp.

Output: the files under /workspace/out, and one line on stdout: "fetched N".
"""

from __future__ import annotations

import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CENTRAL = "https://repo1.maven.org/maven2/"
MAX_FILE = 256 << 20
_NAME = re.compile(r"[0-9]{1,5}\.(?:jar|jar\.sha1)")
_PATH = re.compile(r"[A-Za-z0-9_.+/-]+\.(?:jar|jar\.sha1)")


class FetchError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        raise FetchError("a redirect; autosp fetches from Maven Central only")


def check(name: str, url: str) -> None:
    """A job autosp could have written, or FetchError."""
    rest = url[len(CENTRAL) :] if url.startswith(CENTRAL) else ""
    if not _NAME.fullmatch(name) or not _PATH.fullmatch(rest) or ".." in rest or "//" in rest:
        raise FetchError(f"refused: {name} {url[:120]}")


def one(opener: urllib.request.OpenerDirector, out: Path, name: str, url: str) -> None:
    for attempt in range(1, 4):
        try:
            with opener.open(url, timeout=60) as res:
                length = res.headers.get("Content-Length")
                data = res.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise FetchError(f"{url}: over {MAX_FILE >> 20} MiB")
            # read(n) returns what came when a connection ends early, with no IncompleteRead:
            # a cut-off jar would only fail the host's hash check. Fetch it again instead.
            if length is not None and length.isdigit() and int(length) != len(data):
                raise OSError(f"{len(data)} of {length} bytes")
            (out / name).write_bytes(data)
            return
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 3:
                raise FetchError(f"{url}: {exc}") from exc


def main(root: Path) -> int:
    jobs = [line.split(" ") for line in (root / "urls.txt").read_text("utf-8").splitlines() if line]
    for job in jobs:
        if len(job) != 2:
            raise FetchError(f"refused: {' '.join(job)[:120]}")
        check(job[0], job[1])
    opener = urllib.request.build_opener(_NoRedirect())
    out = root / "out"
    with ThreadPoolExecutor(max_workers=8) as pool:
        for future in [pool.submit(one, opener, out, n, u) for n, u in jobs]:
            future.result()
    return len(jobs)


if __name__ == "__main__":
    try:
        print(f"fetched {main(Path('/workspace'))}")
    except FetchError as exc:
        print(f"autosp-fetch: {exc}", file=sys.stderr)
        sys.exit(3)
