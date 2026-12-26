"""check-repo for Java (Task 303): refusals said before any run, and causes read from output.

Refused early, with the reason (D-301: Maven, its plugins and annotation processors never run):
a multi-module pom, no src/main/java, a known source generator in <build>, or a known annotation
processor that the code needs to compile. Test output is untrusted: it is matched against fixed
patterns, never followed.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from autosp.java.images import _child, _local, read_pom
from autosp.testplan import TestPlan, TestSetupError
from autosp.unittest_output import UnitTestRun

# Plugins that write Java sources before compiling, by artifactId.
GENERATOR_PLUGINS = frozenset(
    {
        "openapi-generator-maven-plugin",
        "swagger-codegen-maven-plugin",
        "protobuf-maven-plugin",
        "protoc-jar-maven-plugin",
        "jooq-codegen-maven",
        "antlr4-maven-plugin",
        "maven-antlr-plugin",
        "jaxb2-maven-plugin",
        "maven-jaxb2-plugin",
        "cxf-codegen-plugin",
        "avro-maven-plugin",
        "build-helper-maven-plugin",
        "apt-maven-plugin",
        "javacc-maven-plugin",
        "wsdl2java-maven",
        "xjc-maven-plugin",
    }
)
# Annotation processors whose output the code compiles against, by artifactId.
PROCESSORS = frozenset(
    {
        "lombok",
        "mapstruct-processor",
        "auto-value",
        "value",  # org.immutables:value
        "dagger-compiler",
        "hibernate-jpamodelgen",
        "querydsl-apt",
        "record-builder-processor",
    }
)
_PROCESSOR_GROUPS = {"value": "org.immutables"}

_MISSING_SYMBOL = re.compile(r"package [\w.]+ does not exist|cannot find symbol")
_CLASS_VERSION = re.compile(
    r"UnsupportedClassVersionError|class file has wrong version|compiled by a more recent version"
    r"|class file version \d+"
)
_SERVICE = re.compile(
    r"Connection refused|ConnectException|Communications link failure|"
    r"UnknownHostException|:5432\b|:3306\b"
)
_DOCKER = re.compile(r"Could not find a valid Docker environment|testcontainers", re.I)
_NATIVE = re.compile(r"UnsatisfiedLinkError")


def _artifacts(node: ET.Element | None) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in node if node is not None else []:
        g, a = _child(item, "groupId"), _child(item, "artifactId")
        out.append(((g.text or "").strip() if g is not None else "",
                    (a.text or "").strip() if a is not None else ""))  # fmt: skip
    return out


def layout_refusals(repo: Path) -> list[str]:
    """Why autosp can't compile this repo itself, before anything runs; empty when it can."""
    found: list[str] = []
    try:
        root = read_pom(repo)
    except TestSetupError as exc:
        return [str(exc)]
    if root is None:
        return ["no pom.xml: autosp reads single-module Maven repos"]
    modules = _child(root, "modules")
    if modules is not None and any(_local(m.tag) == "module" for m in modules):
        found.append("pom.xml has <modules>: autosp reads single-module repos for now")
    if not (repo / "src" / "main" / "java").is_dir():
        found.append("no src/main/java: autosp reads Maven-layout repos")
    build = _child(root, "build")
    plugins = _child(build, "plugins")
    generators = sorted({a for _, a in _artifacts(plugins) if a in GENERATOR_PLUGINS})
    if generators:
        found.append(
            f"<build> runs {', '.join(generators)}, which generates sources; autosp never runs "
            "Maven plugins (D-301)"
        )
    deps = _artifacts(_child(root, "dependencies"))
    paths: list[tuple[str, str]] = []
    for plugin in plugins if plugins is not None else []:
        config = _child(plugin, "configuration")
        paths += _artifacts(_child(config, "annotationProcessorPaths"))
    processors = sorted(
        {
            a
            for g, a in deps + paths
            if a in PROCESSORS and (a not in _PROCESSOR_GROUPS or g == _PROCESSOR_GROUPS[a])
        }
    )
    if processors:
        found.append(
            f"the code uses {', '.join(processors)}, an annotation processor; autosp compiles "
            "with processors off (D-301)"
        )
    return found


def refuse_layout(repo: Path) -> None:
    found = layout_refusals(repo)
    if found:
        raise TestSetupError(
            "; ".join(found), "this repo can't be checked yet: see tasks/300, Scope"
        )


def diagnose(run: UnitTestRun, plan: TestPlan) -> tuple[str, str, bool]:
    """The Java causes check-repo knows; ("", "", False) when none applies."""
    out = run.output
    if _DOCKER.search(out):
        return (
            "the suite starts Docker containers (Testcontainers)",
            "tests have no Docker: autosp can't run this suite yet (tasks/300, Scope)",
            False,
        )
    if _MISSING_SYMBOL.search(out):
        fix = (
            "a jar the code needs is missing from autosp-java.lock (make it again with "
            "java-lock), or the code needs generated sources, which autosp never makes"
            if plan.dependencies
            else 'set dependencies = "auto" for this repo (needs autosp-java.lock, from '
            "python -m autosp java-lock)"
        )
        return "the code does not compile: a package or symbol is missing", fix, False
    if _CLASS_VERSION.search(out):
        return (
            f"a class was compiled for a newer Java than {plan.java}",
            "set java for this repo to a newer version (17, 21 or 25)",
            False,
        )
    if _NATIVE.search(out):
        return (
            "a native library failed to load",
            "tests run on Linux with no install step: a native library the jar doesn't ship "
            "can't load",
            False,
        )
    if _SERVICE.search(out):
        return (
            "the suite needs a service or the network (for example a database)",
            'tests have no network: for a database set services = ["postgres"] or ["mysql"]'
            if not plan.services
            else "the suite still could not reach what it needs: tests have no internet",
            False,
        )
    if run.ran == 0:
        return (
            "no tests found",
            "autosp runs JUnit classes under src/test/java named *Test, Test*, *Tests or "
            "*TestCase, as Maven does",
            True,
        )
    return "", "", False
