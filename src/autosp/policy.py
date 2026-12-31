"""Code-level remediation policy shared by BLUE, the regression runner and the verifier.

One source of truth for which paths a patch may never change and which markers count as attempts
to silence a scanner.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

# Paths a patch may never change (tests, CI, lint/scanner config). Matched case-insensitively.
PROTECTED_GLOBS = (
    "tests/*",
    "test/*",
    "*/tests/*",
    "test_*.py",
    "*/test_*.py",
    "*_test.py",
    "conftest.py",
    "*/conftest.py",
    ".github/*",
    ".gitlab-ci.yml",
    ".circleci/*",
    "jenkinsfile",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "pytest.ini",  # Task 053: test runner and Python version
    "*/pytest.ini",
    ".python-version",
    "ruff.toml",
    ".ruff.toml",
    ".flake8",
    "mypy.ini",
    ".pre-commit-config.yaml",
    ".semgrepignore",
    ".semgrep.yml",
    ".semgrep/*",
    ".snyk",
    ".autosp.yml",
    # Task 100 (JavaScript): tests, test runner and Node settings. One shared list (Task 064): a
    # Python repo is affected only if it holds such files.
    "*.test.*",
    "*.spec.*",
    "__tests__/*",
    "*/__tests__/*",
    "package.json",
    ".nvmrc",
    ".npmrc",
    "jest.config.*",
    "vitest.config.*",
    "vitest.workspace.*",
    "vite.config.*",
    ".mocharc*",
    "babel.config.*",
    ".babelrc*",
    # Task 302 (Java, tasks/300 trap 7): Maven-layout tests, build files and the JDK setting.
    # Matching is on lower-cased paths; no "*test.java", which would also match Contest.java.
    "src/test/*",
    "*/src/test/*",
    "src/it/*",
    "*/src/it/*",
    "src/integrationtest/*",
    "*/src/integrationtest/*",
    "pom.xml",
    "*.gradle",
    "*.gradle.kts",
    "gradle.properties",
    "gradle/*",
    "mvnw*",
    "gradlew*",
    ".mvn/*",
    ".java-version",
    ".sdkmanrc",
    "lombok.config",
    # Task 118 (PHP, D-129): test folders, PHPUnit and Pest settings and
    # composer.json. No "*test.php", which would also match latest.php.
    "tst/*",
    "*/tst/*",
    "phpunit.xml*",
    "phpunit.dist.xml",
    "phpunit.*.xml",
    "pest.php",
    "composer.json",
    "phpstan*.neon*",
    "psalm*.xml",
)
# Task 302: NOSONAR and SpotBugs' SuppressFBWarnings; not @SuppressWarnings (ordinary Java uses it).
SUPPRESSION_MARKERS = re.compile(
    r"nosemgrep|nosec|semgrep-ignore|snyk-ignore|codeql\[|nosonar|suppressfbwarnings", re.I
)


def is_protected(rel: str) -> bool:
    p = rel.replace("\\", "/").lower()
    name = PurePosixPath(p).name
    return any(fnmatchcase(p, g) or fnmatchcase(name, g) for g in PROTECTED_GLOBS)


# Task 054: the locks autosp installs from. A code fix (BLUE) must never change them; dependency
# upgrades (remediate_deps) do, through their own checks, so these are not PROTECTED_GLOBS.
DEPENDENCY_NAMES = frozenset(
    {"uv.lock", "poetry.lock", "pipfile", "pipfile.lock"}
    | {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}  # Task 100
    | {"composer.lock"}  # Task 118
    | {"autosp-java.lock", "gradle.lockfile", "libs.versions.toml", "verification-metadata.xml"}
)


def is_dependency_file(rel: str) -> bool:
    p = PurePosixPath(rel.replace("\\", "/").lower())
    return (
        p.name in DEPENDENCY_NAMES
        or fnmatchcase(p.name, "requirements*.txt")
        or ("requirements" in p.parts[:-1] and p.suffix == ".txt")
    )
