"""Per-tool SARIF mapping profiles (Task 014).

A profile only changes where CWE identifiers and stable fingerprints are looked up. Unknown tools
use the generic profile and are reported as warnings so nothing is silently guessed.

autosp ingests CodeQL SARIF that the customer produced; it never runs the CodeQL CLI on customer
code (CodeQL CLI license restriction, docs/decisions.md D-031). The one exception is autosp's own
open-source outreach on public, OSI-licensed GitHub.com repositories (Task 065, D-053, codeql.py).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    name: str
    driver_names: tuple[str, ...]  # lower-case tool.driver.name values
    fingerprint_keys: tuple[str, ...]  # preferred keys in fingerprints / partialFingerprints
    cwe_property_keys: tuple[str, ...]  # rule.properties keys holding CWE ids (besides tags)


SEMGREP = Profile(
    "semgrep", ("semgrep oss", "semgrep", "semgrep ce", "opengrep"), ("matchBasedId/v1",), ()
)
CODEQL = Profile("codeql", ("codeql",), ("primaryLocationLineHash",), ())
SNYK_CODE = Profile("snyk-code", ("snykcode", "snyk code"), ("0", "1"), ("cwe",))
GENERIC = Profile("generic", (), (), ())

PROFILES = (SEMGREP, CODEQL, SNYK_CODE)


def select_profile(driver_name: str) -> tuple[Profile, bool]:
    """Return (profile, known). Unknown tools get the generic profile with known=False."""
    name = driver_name.strip().lower()
    for profile in PROFILES:
        if name in profile.driver_names:
            return profile, True
    return GENERIC, False
