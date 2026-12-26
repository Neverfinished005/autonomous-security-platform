"""Java images and the Java version for a repo (Task 302, D-300; mirrors D-101 for Node).

Each supported major line is a digest-pinned Eclipse Temurin JDK in config/java_images.toml plus
autosp's launcher and jars (docker/java-test/). The version comes from the operator's setting,
then `.java-version`, then pom.xml, then the default; the smallest supported JDK at or above what
the repo asks for runs it. Anything autosp can't map to a listed version is refused with the
reason, never run on another one.
"""

from __future__ import annotations

import functools
import hashlib
import re
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from autosp.testplan import DEFAULT_JAVA, ROOT, TestSetupError, image_present

JAVA_IMAGES_PATH = ROOT / "config" / "java_images.toml"
BUILD_DIR = ROOT / "docker" / "java-test"
IMAGE_REPO = "autosp-java"  # local only: the sandbox runs autosp-* images with --pull never
AUTOSP_DIR = "/opt/autosp/java"  # autosp's own files inside the image
MAX_POM_BYTES = 1 << 20
_PROPERTY = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")
_DOCTYPE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.I)


@dataclass(frozen=True)
class JavaImage:
    major: str
    version: str  # the JVM's java.version, checked when the image is built
    base: str


@functools.cache
def load_java_images(path: Path = JAVA_IMAGES_PATH) -> dict[str, JavaImage]:
    data = tomllib.loads(path.read_text("utf-8")).get("images", {})
    images = {m: JavaImage(m, str(v["version"]), str(v["base"])) for m, v in data.items()}
    for img in images.values():
        if "@sha256:" not in img.base or not img.version.startswith(img.major + "."):
            raise ValueError(f"java_images.toml: {img.major} must pin a digest and its version")
    return images


def java_image_tag(img: JavaImage, build_dir: Path = BUILD_DIR) -> str:
    """Local tag of a built image; it changes whenever the base or any autosp file changes."""
    h = hashlib.sha256(img.base.encode())
    for path in sorted(p for p in build_dir.rglob("*") if p.is_file()):
        h.update(path.relative_to(build_dir).as_posix().encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return f"{IMAGE_REPO}:{img.major}-{h.hexdigest()[:12]}"


def build_java_image(major: str) -> str:
    """Build (or reuse) the Java test image for `major` and check its version. Needs network."""
    img = load_java_images()[major]
    tag = java_image_tag(img)
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             "--label", f"autosp.java={img.version}", str(BUILD_DIR)],
            check=True, capture_output=True,
        )  # fmt: skip
    out = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, "java", "-version"],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    m = re.search(r'version "([^"]+)"', out.stderr)
    if m is None or m[1] != img.version:
        got = m[1] if m else out.stderr[:80]
        raise RuntimeError(f"{tag}: expected Java {img.version}, image reports {got!r}")
    return tag


def _supported() -> str:
    return ", ".join(f"{m} ({i.version})" for m, i in load_java_images().items())


def java_level(text: str, where: str) -> int:
    """A Java level as build files write it: 17, 17.0.2, or the old 1.8 form for 8."""
    value = text.strip()
    if m := re.fullmatch(r"1\.([1-9])(?:\.\d+)*", value):
        return int(m[1])
    if m := re.fullmatch(r"(\d{1,2})(?:\.\d+){0,2}", value):
        return int(m[1])
    raise TestSetupError(f"{where} says {value[:40]!r}; autosp needs a Java version number")


def pick_major(level: int, where: str) -> str:
    """The smallest supported JDK at or above `level` (release 11 code compiles on 17)."""
    images = load_java_images()
    ok = sorted(int(m) for m in images if int(m) >= level)
    if not ok:
        raise TestSetupError(f"{where} asks for Java {level}; autosp runs {_supported()}")
    return str(ok[0])


def repo_java(repo: Path) -> str:
    """Major version for the repo: .java-version, then pom.xml, then the default (D-300)."""
    pin = repo / ".java-version"
    if pin.is_file():
        lines = [s.strip() for s in pin.read_text("utf-8", "replace").splitlines()]
        line = next((s for s in lines if s and not s.startswith("#")), "")
        return pick_major(java_level(line, ".java-version"), ".java-version")
    found = pom_java_level(repo)
    if found is None:
        return DEFAULT_JAVA
    value, where = found
    return pick_major(java_level(value, where), where)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(node: ET.Element | None, name: str) -> ET.Element | None:
    if node is None:
        return None
    return next((c for c in node if _local(c.tag) == name), None)


def read_pom(repo: Path) -> ET.Element | None:
    """The repo's top pom.xml, parsed with the stdlib; a DOCTYPE or ENTITY is refused (entity
    expansion), as is a file over 1 MiB."""
    path = repo / "pom.xml"
    if not path.is_file():
        return None
    data = path.read_bytes()
    if len(data) > MAX_POM_BYTES:
        raise TestSetupError(f"pom.xml is over {MAX_POM_BYTES >> 20} MiB")
    if _DOCTYPE.search(data):
        raise TestSetupError("pom.xml has a DOCTYPE or ENTITY declaration; autosp refuses them")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise TestSetupError(f"pom.xml can't be read: {exc}") from exc
    if _local(root.tag) != "project":
        raise TestSetupError("pom.xml: the top element is not <project>")
    return root


def pom_java_level(repo: Path) -> tuple[str, str] | None:
    """(value, where it was read) from pom.xml: maven.compiler.release, the compiler plugin's
    <release>, java.version, then maven.compiler.source. ${...} is resolved from the pom's own
    properties; anything still unresolved (a parent's property, say) is refused, named."""
    root = read_pom(repo)
    if root is None:
        return None
    props_node = _child(root, "properties")
    entries: list[ET.Element] = list(props_node) if props_node is not None else []
    props = {_local(p.tag): (p.text or "").strip() for p in entries}
    plugin_release = None
    plugins = _child(_child(root, "build"), "plugins")
    for plugin in plugins if plugins is not None else []:
        artifact = _child(plugin, "artifactId")
        if artifact is not None and (artifact.text or "").strip() == "maven-compiler-plugin":
            release = _child(_child(plugin, "configuration"), "release")
            if release is not None and (release.text or "").strip():
                plugin_release = (release.text or "").strip()
    candidates = [
        (props.get("maven.compiler.release"), "pom.xml maven.compiler.release"),
        (plugin_release, "pom.xml maven-compiler-plugin <release>"),
        (props.get("java.version"), "pom.xml java.version"),
        (props.get("maven.compiler.source"), "pom.xml maven.compiler.source"),
    ]
    for value, where in candidates:
        if value:
            return _resolve(value, props, where), where
    return None


def _resolve(value: str, props: dict[str, str], where: str) -> str:
    for _ in range(5):
        m = _PROPERTY.fullmatch(value.strip())
        if m is None:
            break
        if m[1] not in props or not props[m[1]]:
            raise TestSetupError(
                f"{where} is {value[:60]!r}, which pom.xml doesn't define (a parent pom's "
                "property, perhaps); set the operator setting java"
            )
        value = props[m[1]]
    if "${" in value:
        raise TestSetupError(f"{where} is {value[:60]!r}; autosp can't resolve it")
    return value
