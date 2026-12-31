"""PHP images and the PHP version for a repo (Task 118, D-129; mirrors D-300 for Java).

Each supported version is a digest-pinned official image in config/php_images.toml plus the
extensions, Composer and autosp's runner files (docker/php-test/). The version comes from the
operator's setting, then composer.json's config.platform.php, then its require.php, then the
default. Anything autosp can't map to a listed version is refused with the reason.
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
from typing import Any

from autosp.testplan import DEFAULT_PHP, ROOT, TestSetupError, image_present

PHP_IMAGES_PATH = ROOT / "config" / "php_images.toml"
BUILD_DIR = ROOT / "docker" / "php-test"
IMAGE_REPO = "autosp-php"  # local only: the sandbox runs autosp-* images with --pull never
AUTOSP_DIR = "/opt/autosp/php"  # autosp's own files inside the image
MAX_JSON = 1 << 20

Version = tuple[int, int, int]


@dataclass(frozen=True)
class PhpImage:
    minor: str
    version: str  # PHP_VERSION, checked when the image is built
    base: str


def _data(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text("utf-8"))


@functools.cache
def load_php_images(path: Path = PHP_IMAGES_PATH) -> dict[str, PhpImage]:
    data = _data(path).get("images", {})
    images = {m: PhpImage(m, str(v["version"]), str(v["base"])) for m, v in data.items()}
    for img in images.values():
        if "@sha256:" not in img.base or not img.version.startswith(img.minor + "."):
            raise ValueError(f"php_images.toml: {img.minor} must pin a digest and its version")
    return images


@functools.cache
def composer_image(path: Path = PHP_IMAGES_PATH) -> str:
    base = str(_data(path)["composer"]["base"])
    if "@sha256:" not in base:
        raise ValueError("php_images.toml: composer must pin a digest")
    return base


def php_image_tag(img: PhpImage, build_dir: Path = BUILD_DIR) -> str:
    """Local tag of a built image; it changes whenever a base or any autosp file changes."""
    h = hashlib.sha256(f"{img.base}\n{composer_image()}\n".encode())
    for path in sorted(p for p in build_dir.rglob("*") if p.is_file()):
        h.update(path.relative_to(build_dir).as_posix().encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return f"{IMAGE_REPO}:{img.minor}-{h.hexdigest()[:12]}"


def build_php_image(minor: str) -> str:
    """Build (or reuse) the PHP test image for `minor`, check its version, and have the Composer
    image that fetches packages. Needs network; no customer code."""
    img = load_php_images()[minor]
    tag = php_image_tag(img)
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             "--build-arg", f"COMPOSER={composer_image()}",
             "--label", f"autosp.php={img.version}", str(BUILD_DIR)],
            check=True, capture_output=True,
        )  # fmt: skip
    if not image_present(composer_image()):
        subprocess.run(["docker", "pull", "-q", composer_image()], check=True, capture_output=True)
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, "php", "-r", "echo PHP_VERSION;"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    if got != img.version:
        raise RuntimeError(f"{tag}: expected PHP {img.version}, image reports {got!r}")
    return tag


# ---------- which version ----------


def read_json(repo: Path, name: str, limit: int = MAX_JSON) -> dict[str, Any]:
    """A JSON object from the repo's top folder; {} when the file isn't there."""
    path = repo / name
    if path.is_symlink():
        raise TestSetupError(f"{name} is a symbolic link; autosp reads a real file only")
    if not path.is_file():
        return {}
    if path.stat().st_size > limit:
        raise TestSetupError(f"{name} is over {limit >> 20} MiB")
    try:
        data = json.loads(path.read_text("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise TestSetupError(f"{name} can't be read: {str(exc)[:120]}") from exc
    if not isinstance(data, dict):
        raise TestSetupError(f"{name}: the top level is not an object")
    return data


def repo_php(repo: Path) -> str:
    """composer.json's config.platform.php if autosp has that version, then require.php, then
    the default. Of several that fit require.php: the default if it does, else the highest."""
    data = read_json(repo, "composer.json")
    images = load_php_images()
    supported = ", ".join(images)
    config = data.get("config")
    platform = config.get("platform") if isinstance(config, dict) else None
    pin = platform.get("php") if isinstance(platform, dict) else None
    if pin is not None:
        m = re.fullmatch(r"(\d+\.\d+)(?:\.\d+)*", str(pin))
        if m is not None and m[1] in images:
            return m[1]
        # else only the oldest PHP the lock was made for: require.php says what the code runs on
    require = data.get("require")
    spec = require.get("php") if isinstance(require, dict) else None
    if spec is None:
        return DEFAULT_PHP
    ok = [m for m, img in images.items() if satisfies(img.version, str(spec))]
    if not ok:
        raise TestSetupError(
            f"composer.json requires PHP {str(spec)[:60]!r}; autosp runs {supported}"
        )
    return DEFAULT_PHP if DEFAULT_PHP in ok else max(ok, key=_parts)


def _parts(text: str) -> Version:
    n = [int(p) for p in text.split(".")][:3]
    return (n + [0, 0, 0])[0], (n + [0, 0, 0])[1], (n + [0, 0, 0])[2]


_NUMBER = r"v?(\d+(?:\.\d+){0,3})"
_CLAUSE = re.compile(rf"(\^|~|>=|<=|!=|<>|==|=|>|<)?\s*{_NUMBER}(\.[*x])?(?:-(?:dev|0))?(?:@dev)?")
_RANGE = re.compile(rf"{_NUMBER}\s+-\s+{_NUMBER}")


def satisfies(version: str, spec: str) -> bool:
    """Composer's constraint grammar for released PHP versions: `||`, spaces or commas for
    "and", ^ ~ and comparisons, wildcards and hyphen ranges. Anything else is refused."""
    if len(spec) > 200:
        raise TestSetupError("composer.json: the PHP constraint is too long to be one")
    v = _parts(version)
    return any([_all(v, part.strip(), spec) for part in re.split(r"\|\|?", spec)])  # reads all


def _all(v: Version, part: str, spec: str) -> bool:
    if part in ("*", "x"):
        return True
    if m := _RANGE.fullmatch(part):  # 8.1 - 8.4 includes every 8.4.z
        return _parts(m[1]) <= v and v[: m[2].count(".") + 1] <= _parts(m[2])[: m[2].count(".") + 1]
    clauses = [c for c in re.split(r"\s*,\s*|(?<=[\d*x])\s+", part) if c]
    if not clauses:
        raise TestSetupError(f"composer.json: PHP constraint {spec[:60]!r} is not supported")
    return all(_one(v, c, spec) for c in clauses)


def _one(v: Version, clause: str, spec: str) -> bool:
    m = _CLAUSE.fullmatch(clause)
    if m is None or (m[3] and m[1] not in (None, "=", "==")):
        raise TestSetupError(
            f"composer.json: PHP constraint {spec[:60]!r} is not supported; set the operator "
            "setting php"
        )
    op, t, n = m[1] or "=", _parts(m[2]), min(m[2].count(".") + 1, 3)
    if m[3]:
        return v[:n] == t[:n]
    if op == "^":  # PHP's major is never 0
        return v >= t and v[0] == t[0]
    if op == "~":  # the last number given may grow: ~8.2 is <9, ~8.2.0 is <8.3
        keep = max(n - 1, 1)
        return v >= t and v[:keep] == t[:keep]
    return {
        "=": v == t, "==": v == t, "!=": v != t, "<>": v != t,
        ">=": v >= t, "<=": v <= t, ">": v > t, "<": v < t,
    }[op]  # fmt: skip
