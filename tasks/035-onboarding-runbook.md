# Task 035: refreshed design-partner onboarding runbook

Status: DONE (2026-10-15; one autosp-owned App, tenant-setup CLI; offboarding deletion with counsel).
Window: design-partner pilot. Depends on: 019, 024, 032, 034, 036 (hosting decision).

## Why
- docs/design-partner-setup.md (019) covers registering and installing the GitHub App, and little
  else.
- Since then the product has gained several pieces a partner and an operator need to know about:
  - assessment ids per run (023);
  - scanner inputs from Semgrep, CodeQL, Snyk and osv (014, 026);
  - false-closure audits (024);
  - per-tenant policies (030, and 032's retention);
  - the evidence pack (034).
- The operator steps (create the tenant, map the installation, run the first assessment) exist only
  as SQL and CLI knowledge in PROGRESS.md.
- A first pilot needs one runbook that takes a partner **from signed scope to first verified PR to
  pilot review**, with no tribal knowledge.

## Proposed structure (docs/onboarding-runbook.md, replacing design-partner-setup.md)
Two audiences, each in its own part:

**Part A: for the partner (sendable as is)**
1. What autosp does and never does: it never merges, never changes tests in a fix PR, and never
   acts outside the scoped repositories.
2. Before we start: the signed scope and authorization (counsel template, blocked on the founder),
   the repositories in scope, and named reviewers.
3. Install the GitHub App on the selected repositories (with the permissions table), and set up
   branch protection.
4. Send findings. For each scanner, how to export the input: Semgrep (`--sarif`), CodeQL (SARIF
   from code scanning), Snyk Code (SARIF), osv-scanner (`--format json`).
5. What you'll see: the PR, the check run, the PR body (gates, the Gate 2 rule, limitations), the
   follow-up regression-test PR (032), and the per-job report.
6. Reviewing and merging. Only a human approval of autosp's exact commit counts. What happens if you
   push to the branch.
7. The pilot review: the evidence pack (034) and what the false-closure audit means.
8. Data handling: what leaves the repository, retention and deletion, and how to uninstall.
9. Contacts and incident reporting.

**Part B: for the operator (internal)**
1. Tenant setup: create the tenant, set tenant policies (major jumps, retention), and map the
   installation id. Today this is SQL; see decision (2).
2. Pre-flight: `python -m autosp doctor` must show all PASS for the tenant's installation. Docker,
   the OSV database (refreshed within 7 days) and the Semgrep image must be present.
3. Running an assessment: the assessment-id convention, `autosp run` with `--sarif` or `--osv`, and
   which `--cwes` to enable.
4. After merges: check the webhook deliveries, run `autosp audit pending`, record verdicts, and
   generate the evidence pack.
5. Secret rotation: the App private key and the webhook secret, step by step, with downtime
   expectations.
6. Troubleshooting table: webhook 401 (secret mismatch), unknown installation, Docker stopped, OSV
   database stale, model rate limits (free tier), and a CLOSED_INCONCLUSIVE with an empty tool log.
7. Offboarding: uninstall, export, then delete tenant data (procedure and what's kept for audit).

## Decisions needed
- **(1) Whose GitHub App.** 019 has each partner register their own private App.
  - For a hosted service, the usual model is **one autosp-owned App** that partners install. It
    has to be marked public on GitHub to be installable outside our account, but it can stay
    unlisted.
  - **I recommend one autosp-owned App** for the hosted pilot: partners don't handle a private key,
    rotation is ours, and setup is three clicks for them. The partner-registered App stays
    documented as the option for partners who insist on owning it.
- **(2) Operator CLI for tenant setup:** `autosp tenant add` and `autosp tenant map-installation`
  (about 1 day, audited, refuses duplicates), or keep the SQL steps in the runbook. I recommend the
  **small CLI**. Hand-typed SQL against an RLS database is where onboarding mistakes happen.
- **(3) Data deletion at offboarding:** the audit log is append-only and hash-chained. I recommend
  deleting repository-derived artefacts and tenant data, and **keeping only the audit chain**
  (ids, hashes, outcomes; no code). The partner should be told this up front, and counsel should
  confirm it.

## Files to touch
- docs/onboarding-runbook.md (new), with docs/design-partner-setup.md reduced to a pointer
- if (2) is approved: src/autosp/cli.py, tests/test_tenant_cli.py
- AGENTS.md routing table (the runbook row)

## Acceptance
- A new operator can onboard a test tenant on JA7M1N/autosp-test, following only the runbook, to a
  verified PR and an evidence pack. This gets checked by doing it once, with the steps that needed
  outside knowledge fixed in the doc.
- Part A has no internal commands or secrets. Every command in Part B is copied from the CLI's
  `--help` output, not from memory.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.
