# Task 025: re-run the scanner on the patched code in Gate 3

Status: DONE (2026-10-14). Approved with D-039 and the explicit gate 3 display addition.
Window: hardening (gap item 2). Depends on: 010, 016, 020, 024. Semgrep CE install approved
2026-10-14.

## Goal
Gate 3 today checks regression plus an `ast` diff audit. The blueprint's Gate 3 also says "static
analysis finds no new high-confidence issue". Add a Semgrep CE re-scan of the original tree and the
patched tree, so VERIFIED_FIXED also requires:
- the original finding no longer reported, and
- no new high-confidence finding introduced by the patch.

Also replace the hand-written Semgrep SARIF fixtures with real Semgrep CE output.

## How Semgrep runs: the official image, inside our sandbox
- Semgrep CE runs as the official `semgrep/semgrep` Docker image, pinned by digest in
  `config/scanners.toml`. Nothing is installed on the host. (Native Windows support for Semgrep is
  limited, and the sandbox already gives us the isolation rules we need.)
- The image runs through the existing `docker_runner` with every sandbox control:
  - non-root user, all capabilities dropped, read-only root filesystem;
  - network `none`, read-only workspace mount;
  - the usual resource limits and timeout.
- Rules come from a pinned, committed rules directory (`src/autosp/verifier/rules/`, one file per
  class we remediate: CWE-89, CWE-79, CWE-639). Semgrep never fetches registry rules
  (`--metrics=off`, offline config only).
- Setup step: `docker pull semgrep/semgrep@<digest>`, done once by `scripts/setup-scanners.sh`.
  That's the "install". CI pulls the same digest.

## Gate 3 rule (extends D-012; dependency upgrades are unchanged and handled in Task 026)
Scan the original and patched trees with the same rules and compare results by rule id and
fingerprint. The match is location-tolerant, so a line moved by the patch is not "new".

| Re-scan result | Gate 3 outcome |
|---|---|
| Original finding gone, nothing new at ERROR severity | pass (if regression and diff audit also pass) |
| Original finding still reported on the patched tree | fail: NOT_FIXED (retry, or escalate when the budget is spent) |
| New ERROR-severity finding introduced by the patch | fail: REGRESSION |
| Scanner can't run (timeout, image missing, parse error) | NEEDS_HUMAN_REVIEW, never "pass" |
| The finding's rule isn't in our pinned rules (e.g. a CodeQL-only rule) | Re-scan recorded "n/a for this finding"; the gate still checks for new ERROR findings |

The verification record gains `gate3.scan`: image digest, rules hash, the original and patched
finding counts, and what matched. Reports and PR bodies list it.

**This changes how VERIFIED_FIXED is decided, so it's recorded as D-039**, amending D-012 for code
classes. That entry is part of approving this brief.

## Real Semgrep fixtures
Run the pinned image against testapps/sqli_app, xss_app and idor_app, and commit the SARIF output
as `tests/fixtures/sarif/semgrep_*_real.sarif`. Keep the hand-written ones too: they cover edge
cases. The SARIF adapter must parse the real files, with a test for each. Any adapter fix this
needs stays within this task.

## Files to touch
- config/scanners.toml (new: image digest, timeouts)
- scripts/setup-scanners.sh (new: pulls the pinned digest and checks it)
- src/autosp/verifier/rescan.py (new: run, parse, compare)
- src/autosp/verifier/rules/*.yml (new: pinned rules)
- src/autosp/verifier/trigate.py (Gate 3 wiring and precedence)
- src/autosp/github/pr_flow.py and src/autosp/report.py (show the re-scan)
- .github/workflows (pull the image)
- docs/decisions.md (D-039), docs/architecture.md (Gate 3 section)
- tests/test_rescan.py (new), tests/fixtures/sarif/*_real.sarif

## Tests
- **Unit, with no Docker:**
  - the compare logic: same, moved line, gone, new ERROR, new WARNING (ignored), unknown rule;
  - outcome precedence with the existing gates;
  - the sandbox spec for the scan is network none, read-only and non-root (asserted, as in
    test_sandbox_policy).
- **Real Docker, required in CI:**
  - The SQLi app: the original tree reports the finding; the BLUE-style parameterized patch clears
    it, giving VERIFIED_FIXED.
  - A patch that "fixes" by adding a second string-built query elsewhere gives REGRESSION.
  - A patch that leaves the query string-built gives NOT_FIXED. Today's diff audit already catches
    some of these; the test proves the re-scan catches it on its own.
  - The same three cases for XSS.
  - The scanner image missing, or a forced timeout, gives NEEDS_HUMAN_REVIEW. Nothing is ever
    marked pass by default.
- **Fixtures:** each real SARIF parses into the expected findings.
- **Regression:** existing end-to-end tests still reach VERIFIED_FIXED with the re-scan on.

## Acceptance criteria
- Gate 3 can't pass on a code class unless the re-scan ran and passed, or was recorded "n/a" for an
  out-of-rules finding.
- Scanner runs use the same sandbox controls as every other run, with no network and pinned
  image + rules. The record shows the digest and rules hash.
- No new Python dependency, no migration, no model calls. The new Docker image is pinned by digest.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Running CodeQL (D-031 forbids it on customer code), Semgrep Pro rules, and dependency upgrades
(Task 026).

## Build notes (2026-10-14)
- Pinned: semgrep/semgrep@sha256:93963d92...e01b (Semgrep CE 1.179.0), config/scanners.toml.
- Added per approval: the report and PR body state gate 3's re-scan explicitly ("pass", "fail",
  "error: not a pass", or "n/a: the scanner did NOT re-check this finding"), via one shared helper.
- **No CWE-639 rule** (the brief listed one): a missing ownership check is not a syntactic pattern,
  so a rule would be noise. IDOR fixes show the re-scan as "n/a: not re-checked" instead.
- **Real fixtures:** only the SQLi app has real Semgrep output. No CE registry pack (p/default,
  p/python, p/security-audit, p/owasp-top-ten, p/xss, p/sql-injection) reports the XSS or IDOR in
  our test apps, so those hand-written fixtures stay as stand-ins. The real SARIF's rules list is
  trimmed to the referenced rule (2.1 MB -> 5 KB); the result is untouched.
- No workflow change: `docker run` pulls the pinned digest in CI; scripts/setup-scanners.sh pulls and
  checks it locally.
- Gate 3 status for NEEDS_HUMAN_REVIEW is now shown as "inconclusive" (was "fail").
