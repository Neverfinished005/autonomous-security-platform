# Roadmap

Source of truth: blueprint Part C.16.1 (Days 1-30 / 31-60 / 61-90) and C.19 (first vertical slice).
Team: 3 developers, 8 weeks. Supporting research: reports/Remediation platform architecture plan.md
(partial; local only, not committed).

## Timing
The blueprint plans 90 days; we have 8 weeks. Windows are kept, compressed:

| Blueprint window | Our weeks | Theme |
|---|---|---|
| Days 1-30 | Weeks 1-3 | Ingest, triage, sandbox, RED + BLUE for SQLi, cost, injection safety |
| Days 31-60 | Weeks 4-6 | Tests, Tri-Gate verifier, merge gate, GitHub PR flow, SQLi end to end |
| Days 61-90 | Weeks 7-8 | Report/audit export, cost across runs, XSS + dependency upgrades, packaging |

## Vulnerability scope (sequenced)
Build **SQLi end to end first** (through human-approved merge) before any other class.

| Order | Class | Reproduction evidence | Gate 2 (mutation) | Window |
|---|---|---|---|---|
| 1 | SQLi (CWE-89) | failing security test against test app | fixed payload corpus | Days 1-60 |
| 2 | XSS (CWE-79) | failing test asserting unescaped output | fixed payload corpus | Days 61-90 |
| 3 | Dependency upgrade (SCA) | vulnerable version in lockfile + reachability note | N/A, recorded as N/A, never "pass" | Days 61-90 |
| 4 | IDOR (CWE-639) | two-user test fixture showing cross-tenant read | ID-swap variants | Days 61-90 stretch, else post-launch |

Notes: IDOR needs auth context Semgrep rarely provides; treat as stretch. Classes without an executable
reproduction may only end INCONCLUSIVE or NEEDS_HUMAN_REVIEW, never VERIFIED_FIXED.

## Window 1: Days 1-30 (weeks 1-3)
Blueprint build: ingestion adapters, normalized schema, BLUE patch generation on one stack, internal
security audit of sandbox isolation.

| Task | Slice |
|---|---|
| 001 | Finding schema + state machine hardened (C.7 fields, MERGE_REVIEW) |
| 002 | Semgrep SARIF ingestion adapter -> normalized findings |
| 003 | Triage with suppression logging |
| 004 | Docker sandbox runner with non-negotiable controls |
| 005 | RED reproduction for SQLi on a deliberately vulnerable Python test app |
| 006 | BLUE patch generation in a disposable workspace only |
| 007 | Cost-per-finding instrumentation (ledger -> cost_to_close) |
| 008 | Prompt-injection containment test |

Exit criteria (blueprint): one real ingested finding produces a candidate patch; zero host
breakouts/credential exfiltration under adversarial prompt-injection testing.
Our proof: Tasks 002-006 run as one scripted flow on the test app producing a patch; Task 008 passes in
CI; every run has a cost record. "Real" finding = a Semgrep run on the test app until a design partner
exists.

## Window 2: Days 31-60 (weeks 4-6)
Blueprint build: test/regression runner, retest automation, independent Tri-Gate verifier, merge
approval gate, scanner-to-SARIF normalization.

| Task | Slice |
|---|---|
| 009 | Test/regression runner on a pristine copy of the test tree (BLUE cannot edit tests/CI/suppressions) |
| 010 | Tri-Gate verifier for SQLi: Gate 1 exploit retest, Gate 2 payload corpus, Gate 3 regression + diff guards |
| 011 | Persistence (Postgres) + hash-chained append-only audit log; merge approval recorded with identity |
| 012 | GitHub App: bot-branch PR + check run; merge only via customer branch protection (App never requests admin) |
| 013 | SQLi end to end: SARIF -> RED -> BLUE -> tests -> Tri-Gate -> MERGE_REVIEW -> human approve -> report |
| 014 | Additional SARIF producers (CodeQL/Snyk Code SARIF profiles) via the same adapter |

Exit criteria (blueprint): one real finding end to end to a human-approved, verified outcome; >=4
design-partner agreements signed. Realistic target: 1 signed + 2-3 in pipeline (research: 4 is
unrealistic for a new company in this window). Recruiting starts week 1, not week 4.

## Window 3: Days 61-90 (weeks 7-8)
Blueprint build: dashboard, audit-trail export, cost instrumentation across 20-30 assessments, GitHub
App packaging.

| Task | Slice |
|---|---|
| 015 | Markdown/JSON report + audit-trail export per assessment (no SOC 2/PCI "satisfaction" claims) |
| 016 | XSS class: reproduction test, payload corpus, Tri-Gate wiring |
| 017 | Dependency-upgrade class: lockfile bump + tests + re-scan; Gate 2 recorded N/A |
| 018 | Cost report across runs (target 20-30 assessments incl. benchmark repos) |
| 019 | GitHub App packaging for design partners (private install) |
| 020 | IDOR class (stretch) |

Exit criteria (blueprint): enough cost data for measured pricing; deployed in design-partner environments
with real verified fixes. Realistic: 10-30 measured findings; 100+ assessments (D-014) is post-launch.

## v2 (post-pilot) - planning only, nothing approved for build
docs/BLUEPRINT_V2.md (what and why, incl. section 2a authorization/legality) and
docs/V2_PHASED_PROMPTS.md (order and per-phase instructions). Phases: D0 discovery and
recommendations (D0.1 built-in scanning, D0.2 recommendation mode, D0.3 DAST on an authorized
staging copy, D0.4 AI pentesting agent), then A pilot support, B sales hooks, C coverage, D workflow,
E trust-gated autonomy. A phase starts only when the founder says "Start Phase X". Where it conflicts
with an existing decision (notably D-010 wedge, D-015 own scanner, the sandbox no-egress policy),
the existing decision wins until the founder records an amendment.

Phase P (founder lifted the freeze 2026-12-10 for one ordered sequence, one item at a time): P1 test
runner (Task 053, D-047) DONE 2026-12-10; P2 dependency wheelhouse (Task 054, D-048) DONE
2026-12-10; P3 `check-repo` (Task 055) built 2026-12-11, awaiting push; next P5 real-repo measurement (gate; needs the paid key), Postgres sidecar and psycopg/
SQLAlchemy capture, lockfile upgrades, language-pack refactor, skills/new-vuln-class.

## Backlog (founder-approved 2026-10-15, not scheduled)
- From the 2026-10-29 onboarding dry run:
  - link `--authorization` to a stored, signed authorization record (the D0.3 table) instead of
    free text;
  - an audited operator procedure for an installation mapped to the wrong tenant (unmap/re-route);
  - a `tenant show` view of a tenant's effective policies.
- Counsel review of the Semgrep public rule-pack license (Semgrep Rules License) before autosp ever
  ships registry rules to customers. Until then, built-in scanning uses autosp's own committed rules
  only (founder, 2026-10-22).
- SQL observation for psycopg and SQLAlchemy in the SQLi Gate 2 query-shape rule (D-042 captures
  `sqlite3` only; other drivers fall back to RED-assertion variants, stated as such).
- Re-run retained regression tests (Task 032) on later assessments of the same repository, to detect
  a fix that regressed and reopen the finding as a new job (needs a retained-tests registry).

## Post-launch
Dashboard UI (Next.js), ZAP/DAST adapter, Snyk Open Source JSON adapter, SSO, durable workflow engine
(Temporal/Hatchet), microVM isolation, AWS hosted deployment hardening, SOC 2 readiness, accredited
pentest partner, post-merge rollback procedure automation, additional languages.

## Pre-code actions (week 1, not tasks)
- Replace the shared Claude Code Pro login with 3 seats (Team plan); sharing breaks Anthropic's terms.
- Separate commercial API key (or Bedrock) for RED/BLUE runtime calls.
- Counsel-reviewed scope/authorization template for design partners.
- Start design-partner outreach.
