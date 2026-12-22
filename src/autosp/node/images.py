"""Node images and the Node version for a repo (Task 100, D-101; mirrors D-047 for Python).

Each supported major line is a digest-pinned base in config/node_images.toml plus autosp's own
files (docker/node-test/). The version comes from the operator's setting, then `.nvmrc`, then
`engines.node` in package.json, then the default. Anything autosp can't map to a listed version is
refused with the reason, never run on another one.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from autosp.testplan import DEFAULT_NODE, ROOT, TestSetupError, image_present

NODE_IMAGES_PATH = ROOT / "config" / "node_images.toml"
BUILD_DIR = ROOT / "docker" / "node-test"
IMAGE_REPO = "autosp-node"  # local only: the sandbox runs autosp-* images with --pull never
AUTOSP_DIR = "/opt/autosp/node"  # autosp's own files inside the image


@dataclass(frozen=True)
class NodeImage:
    major: str
    version: str  # full X.Y.Z of the pinned base, compared against engines.node
    base: str


@functools.cache
def load_node_images(path: Path = NODE_IMAGES_PATH) -> dict[str, NodeImage]:
    data = tomllib.loads(path.read_text("utf-8")).get("images", {})
    images = {m: NodeImage(m, str(v["version"]), str(v["base"])) for m, v in data.items()}
    for img in images.values():
        if "@sha256:" not in img.base or not img.version.startswith(img.major + "."):
            raise ValueError(f"node_images.toml: {img.major} must pin a digest and its version")
    return images


def node_image_tag(img: NodeImage, build_dir: Path = BUILD_DIR) -> str:
    """Local tag of a built image; it changes whenever the base or any autosp file changes."""
    h = hashlib.sha256(img.base.encode())
    for path in sorted(p for p in build_dir.rglob("*") if p.is_file()):
        h.update(path.relative_to(build_dir).as_posix().encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return f"{IMAGE_REPO}:{img.major}-{h.hexdigest()[:12]}"


def build_node_image(major: str) -> str:
    """Build (or reuse) the Node test image for `major` and check its version. Needs network."""
    img = load_node_images()[major]
    tag = node_image_tag(img)
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             "--label", f"autosp.node={img.version}", str(BUILD_DIR)],
            check=True, capture_output=True,
        )  # fmt: skip
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, "node", "--version"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    if got != f"v{img.version}":
        raise RuntimeError(f"{tag}: expected Node {img.version}, image reports {got!r}")
    return tag


def _supported() -> str:
    return ", ".join(f"{m} ({i.version})" for m, i in load_node_images().items())


def repo_node(repo: Path) -> str:
    """Major version for the repo: .nvmrc, then engines.node, then the default (D-101)."""
    images = load_node_images()
    engines = _engines(repo)
    nvmrc = repo / ".nvmrc"
    if nvmrc.is_file():
        lines = [s.strip() for s in nvmrc.read_text("utf-8", "replace").splitlines()]
        line = next((s for s in lines if s and not s.startswith("#")), "")
        m = re.fullmatch(r"v?(\d+)(?:\.\d+){0,2}", line)
        if m is None:
            raise TestSetupError(
                f".nvmrc says {line[:40]!r}; autosp needs a version number (aliases such as "
                f"lts/* or node mean different versions over time); autosp runs {_supported()}"
            )
        if m[1] not in images:
            raise TestSetupError(f".nvmrc asks for Node {m[1]}; autosp runs {_supported()}")
        if engines is not None and not satisfies_range(images[m[1]].version, engines):
            raise TestSetupError(
                f".nvmrc asks for Node {m[1]} but engines.node {engines!r} does not allow "
                f"{images[m[1]].version}"
            )
        return m[1]
    if engines is None:
        return DEFAULT_NODE
    ok = [m for m, img in images.items() if satisfies_range(img.version, engines)]
    if not ok:
        raise TestSetupError(f"engines.node {engines!r} allows none of {_supported()}")
    return max(ok, key=int)


def _engines(repo: Path) -> str | None:
    path = repo / "package.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TestSetupError(f"package.json can't be read: {exc}") from exc
    engines = data.get("engines") if isinstance(data, dict) else None
    spec = engines.get("node") if isinstance(engines, dict) else None
    if spec is None:
        return None
    if not isinstance(spec, str):
        raise TestSetupError("package.json: engines.node must be a string")
    return spec


# ---------- npm semver ranges, enough for engines.node (stdlib only) ----------

Version = tuple[int, int, int]
_PART = r"v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
_COMPARATOR = re.compile(r"(>=|<=|>|<|=|\^|~>|~)?\s*" + _PART)
_HYPHEN = re.compile(_PART + r"\s+-\s+" + _PART)
_ANY = {"x", "X", "*"}


def _partial(groups: tuple[str | None, ...]) -> list[int]:
    """The given numeric parts of X[.Y[.Z]]; a wildcard ends them."""
    out: list[int] = []
    for g in groups:
        if g is None or g in _ANY:
            break
        out.append(int(g))
    return out


def _bump(parts: list[int]) -> Version:
    """The first version above every X[.Y] that starts with `parts`."""
    p = parts[:-1] + [parts[-1] + 1]
    return (p + [0, 0, 0])[0], (p + [0, 0, 0])[1], (p + [0, 0, 0])[2]


def _full(parts: list[int]) -> Version:
    p = parts + [0, 0, 0]
    return p[0], p[1], p[2]


def _comparators(op: str, parts: list[int]) -> list[tuple[str, Version]]:
    if not parts:  # *, x: anything (except "<*", which matches nothing)
        return [("<", (0, 0, 0))] if op in ("<", ">") else []
    exact = len(parts) == 3
    if op in ("", "="):
        return [("=", _full(parts))] if exact else [(">=", _full(parts)), ("<", _bump(parts))]
    if op == ">":
        return [(">", _full(parts))] if exact else [(">=", _bump(parts))]
    if op == ">=":
        return [(">=", _full(parts))]
    if op == "<":
        return [("<", _full(parts))]
    if op == "<=":
        return [("<=", _full(parts))] if exact else [("<", _bump(parts))]
    if op in ("~", "~>"):
        return [(">=", _full(parts)), ("<", _bump(parts[:2]))]
    # ^: the leftmost non-zero part may not change
    nonzero = next((i for i, p in enumerate(parts) if p != 0), len(parts) - 1)
    return [(">=", _full(parts)), ("<", _bump(parts[: nonzero + 1]))]


_CMP = {
    "=": lambda a, b: a == b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
}


def satisfies_range(version: str, spec: str) -> bool:
    """npm semver check of a release X.Y.Z against a range: `>= > <= < =`, `^`, `~`, x/*, `||`,
    hyphen ranges. Prerelease tags and anything else are refused, never guessed."""
    v = _full([int(p) for p in version.split(".")])
    for alternative in spec.split("||"):
        text = alternative.strip()
        hyphen = _HYPHEN.fullmatch(text)
        checks: list[tuple[str, Version]] = []
        if hyphen:
            low, high = _partial(hyphen.groups()[:3]), _partial(hyphen.groups()[3:])
            checks = _comparators(">=", low) + (_comparators("<=", high) if high else [])
        else:
            pos = 0
            while pos < len(text):
                if text[pos].isspace():
                    pos += 1
                    continue
                m = _COMPARATOR.match(text, pos)
                if m is None or (m.end() < len(text) and not text[m.end()].isspace()):
                    raise TestSetupError(
                        f"engines.node {spec!r}: {text[pos:][:30]!r} not understood"
                    )
                checks += _comparators(m[1] or "", _partial(m.groups()[1:]))
                pos = m.end()
        if all(_CMP[op](v, t) for op, t in checks):
            return True
    return False
