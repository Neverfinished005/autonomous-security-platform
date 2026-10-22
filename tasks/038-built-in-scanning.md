# Task 038: built-in scanning (Phase D0.1)

Status: IN PROGRESS (approved 2026-10-22: own rules only, `run --scan` plus scan-only `autosp scan`,
defaults CWE-89/CWE-79/SCA). Code done; baselines running.
Window: Phase D0 (docs/BLUEPRINT_V2.md). Depends on: 002, 014, 017, 021, 025, 026.

## Goal
A customer no longer has to run a scanner and send us its output. autosp runs Semgrep and
osv-scanner itself, on the repository already in scope, and the results go into the existing ingest
path and pipeline unchanged. A customer's own SARIF / osv JSON stays supported exactly as today.

## Proposed flow
1. **New input mode** `python -m autosp run --scan --repo <checkout> ...` alongside `--sarif` and
   `--osv`, mutually exclusive with them. Every other flag is unchanged, `--authorization` included:
   D0.1 is static analysis of code we already have access to, so it needs the repository in scope
   but not the attack authorization of section 2a.
2. **Semgrep:**
   - the pinned image from config/scanners.toml and **autosp's committed rules**
     (src/autosp/verifier/rules/), the same set Gate 3 uses;
   - run over a copy of the repo (`.git` and the usual exclusions left out) in the existing sandbox:
     no network, read-only mount, non-root;
   - output as **SARIF**, fed through the existing `parse_sarif` (Semgrep profile), so finding ids,
     triage and dedup behave as they do for uploaded SARIF.
3. **osv-scanner:**
   - the pinned image and the local OSV database, offline, same sandbox;
   - `scan source --offline -r` over the repo copy, JSON output, fed through the existing
     `parse_osv` and the one-upgrade-per-package planner (030);
   - a missing or stale database (older than 7 days) is an **osv error**, reported as such. The
     Semgrep half still runs.
4. **Recording:**
   - each scanner's raw output is hashed and stored as a raw report, like an uploaded one;
   - code findings go to `run_pipeline` and dependency findings to `run_pipeline_osv`, under the
     same assessment id.
5. **An honest discovery record.** A new `discovery.completed` audit entry, plus a block in the CLI
   output, the per-job report header and the evidence pack's scope section. For each scanner it
   gives:
   - the name, version, image digest, and rules hash or OSV database date;
   - the status: `ok`, `error: <reason>`, or `skipped`;
   - the number of findings.

   Wording is fixed in code:
   - **N findings**;
   - **"no findings from these scanners and rules"** (never "clean", "secure" or "no
     vulnerabilities");
   - **"scanner error: ..."**: never counted as zero findings.
6. **The coverage statement is always printed with the discovery record**, whatever was found.
   Measured on 2026-10-22, autosp's pinned rules found:
   - testapps/sqli_app: 1 (CWE-89);
   - xss_app: 1 (CWE-79);
   - idor_app: 0;
   - sca_app: 0 (its finding comes from osv-scanner).

   The fixed text:
   > Built-in coverage is narrow. Semgrep runs 2 autosp rules for Python only: SQL built from strings
   > reaching execute() (CWE-89) and HTML built from unescaped input (CWE-79). No built-in rule
   > detects IDOR or any other class. osv-scanner checks dependencies in manifest and lock files it
   > recognises, against an offline database dated <date>. These rules have been validated only on
   > autosp's test apps. No findings does not mean the code is secure.

## Decisions needed from you
- **(1) Rules source:** autosp's own committed rules only, or also Semgrep's registry rule packs
  (vendored and pinned, still offline).
  - **I recommend our own rules only for now.** The registry rules are published under the Semgrep
    Rules License, which as I understand it restricts using them inside a product or service offered
    to others. That is **UNVERIFIED**: it needs a read of the current license text, or counsel,
    before we ship any registry rule to customers.
  - Our rules are narrow, but they're ours, pinned, and already used by Gate 3.
  - Broader rules would be a follow-up, with their own rule-quality baseline.
- **(2) Command shape:** `run --scan`, which scans and then remediates (my recommendation), or also a
  scan-only `autosp scan` command that just lists what was found. Scan-only becomes useful once D0.2
  turns findings it can't fix into recommendations; I'd add it with D0.2, not now.
- **(3) Default classes with `--scan`:** enable CWE-89, CWE-79 and SCA, which is what the built-in
  scanners can find, unless `--cwes` is given. CWE-639 stays opt-in: no built-in rule finds it, so
  enabling it does nothing here.

## Tests
- **Unit (fake runner):**
  - Semgrep SARIF goes through the existing ingest, with the same finding ids an uploaded copy of
    that SARIF gets;
  - zero results gives the "no findings from these scanners and rules" wording plus the coverage
    statement, never "clean";
  - a scanner crash, timeout or unparsable output gives `error`, never zero findings;
  - a stale OSV database gives an osv error while Semgrep's findings still proceed;
  - `--scan` is refused together with `--sarif` or `--osv`.
- **Sandbox policy:** each scan's spec has no network, a read-only workspace, and runs non-root.
  The Docker probes from Task 008 already cover the runtime.
- **Real Docker end to end** (fake models, real Postgres):
  - `--scan` on sqli_app gives a CWE-89 finding, then the existing pipeline, then VERIFIED_FIXED;
  - xss_app likewise gives CWE-79;
  - idor_app gives 0 Semgrep findings, with the coverage statement naming IDOR as not detected;
  - sca_app gives the setuptools finding from osv-scanner;
  - the raw outputs are stored, `discovery.completed` is audited, and the evidence pack shows the
    discovery block.
- **No model calls during discovery** (asserted). Models are called only by the existing pipeline
  afterwards.

## Measurement
Free tier, testapps only, labelled "dev model, not for pricing":
- 5 runs each with `--scan` on sqli_app and xss_app, plus 1 on sca_app;
- compared with the 2026-10-15 baseline, which used uploaded SARIF;
- results in a dated reliability note.

Expected: the same verification rate, because the findings are the same. Any difference gets
explained.

## Files to touch
- src/autosp/discovery.py (new: run both scanners, build the discovery record and coverage text)
- src/autosp/verifier/rescan.py, osv_rescan.py (reuse their sandbox specs: small refactors, no
  behaviour change)
- src/autosp/cli.py (`run --scan`)
- src/autosp/report.py, src/autosp/evidence_pack.py (discovery block)
- docs/architecture.md, docs/onboarding-runbook.md (A4: scanner output becomes optional), README
- tests/test_discovery.py (new)

## Acceptance
- `run --scan` finds the test apps' findings with no customer-supplied scanner output, and the
  pipeline handles them exactly as uploaded input.
- No output ever calls a repository clean or secure. The coverage statement appears on every
  discovery record, and scanner errors are never shown as zero findings.
- The sandbox rules are unchanged: no network, read-only, non-root.
- No migration (the raw_reports table exists), no new dependency, no new GitHub App permission.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Registry rule packs, languages other than Python, CodeQL (D-031), recommendation mode (D0.2, the
next brief), and anything that touches a running target (D0.3/D0.4, frozen).
