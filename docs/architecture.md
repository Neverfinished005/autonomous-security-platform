# Architecture

Source: blueprint Part C.5-C.11.

## Implemented so far (2026-10-15, Tasks 001-031)
- **Ingest and triage:** SARIF (Semgrep, CodeQL, Snyk Code) and osv-scanner adapters (`ingest/`),
  deterministic triage with logged suppressions (`triage.py`). Dependency findings come one per
  package with every advisory (030). Paths in other scanners' SARIF are normalised before the
  finding id is computed (Task 307): `uriBaseId` chains resolved, `file:` URIs, Windows paths, `%`-escapes
  and `./` handled, and absolute paths made relative to the repository being fixed (a warning
  names each change, and a path not in the repository is kept as reported). A rule tagged with
  several CWEs is classed by the first enabled one.
- **Agents:** RED reproduction and BLUE patching (`agents/`), using a swappable provider layer
  (Gemini free tier for development, Anthropic mocked until a paid key; D-036, D-038) and per-tool
  argument schemas.
- **Sandbox:** Docker runner with non-negotiable controls (`sandbox/`).
- **Verification:**
  - Regression runner (`testing.py`).
  - Tri-Gate verifier for SQLi, XSS and IDOR (`verifier/trigate.py`). XSS Gate 2 uses a
    code-owned, context-aware rule (`verifier/xss_oracle.py`, D-041); SQLi Gate 2 a query-shape
    rule (`verifier/sqli_oracle.py`, D-042). Gate 3 adds a pinned
    Semgrep re-scan (`verifier/rescan.py`, D-039).
  - Dependency-upgrade profile (`verifier/dependency.py`, D-012a) with an offline osv-scanner
    re-scan (`verifier/osv_rescan.py`, D-040/D-040a) and a one-version-per-package planner
    (`remediate_deps.py`).
- **Orchestration and policy:** the deterministic orchestrator (`pipeline.py`), the state machine
  with the human merge gate (`state_machine.py`), and per-tenant policies
  (`tenant_policy.py`, `config/tenant_policies.toml`).
- **Storage and audit:** PostgreSQL with RLS and a hash-chained audit log (`db/`, migrations
  0001-0005).
- **Delivery:** GitHub App PR flow and webhook service (`github/`).
- **Retention loop** (`retention.py`, Task 032, D-043): after a merged fix, RED's hash-checked test
  is re-run on the merge commit in the sandbox and offered in a follow-up regression-test PR (same
  human gate, audited; per-tenant `retention` policy; runs after the webhook reply). JavaScript
  (Task 103, D-109): `autosp-tests/<finding>.cjs`, re-run with `node --test` whatever the repo's
  runner (`node/retain.py`); a test needing Postgres or MySQL only when that service is set.
  Task 116: Redis (Valkey) and MongoDB as further services at localhost (D-123); an operator's build
  before every test run, in its own container, with checked source maps (`node/build.py`, D-124).
  Workspaces: the operator's package from the root lock, and the suites of the packages that use a
  changed one (`node/workspaces.py`, D-125).
  `follow_calls`: request values followed between functions and files for `--scan` and Gate 3
  (`node/flow.py`, `docker/node-test/autosp/flow.cjs`, D-126).
  `browser_pages`: XSS in browser code, shown and re-checked by opening a page in a pinned headless
  Chromium (`node/page.py`, `docker/browser-test/`, `config/browser_image.toml`, D-127).
- **Lock refresh** (`node/refresh.py`, `lock_refresh.py`, Task 107, D-113): the operator command
  `autosp refresh-lock` upgrades old hashes in a JavaScript repo's package-lock.json or yarn.lock in
  place (no version change) and, with `--open-pr`, offers the file as a pull request. The fetch
  sandbox gets registry URLs only; every tarball is checked against the old lock's own hashes and
  the registry's sha512. No finding, no job, no VERIFIED_FIXED; the webhook audits merge or close.
- **Evidence and reporting:**
  - Per-job reports and assessment export (`report.py`, `export.py`).
  - Built-in scanning (`discovery.py`, Task 038, D0.1 under D-044): `run --scan` / `autosp scan`
    run Semgrep (autosp's committed rules) and osv-scanner in the offline sandbox; output feeds the
    existing ingest. `discovery.completed` audit entry; every record carries the coverage statement;
    no findings is never "clean", a scanner error is never zero findings.
  - For a JavaScript repo (`node/discover.py`, `node/scan_files.py`, Task 112, D-119): JavaScript's
    CWE-89 and CWE-79 rules on the server-side files autosp picks; the rest is counted by reason, and
    a file Semgrep didn't fully read is a scanner error. Own coverage statement.
  - CodeQL for outreach (`codeql.py`, Task 065, D-053): `--codeql OWNER/NAME` adds CodeQL to
    discovery for a public, OSI-licensed GitHub.com repository only (checked through GitHub's API
    and the checkout before it runs). Local `autosp-codeql` image (scripts/setup-codeql.sh), sandbox
    with network `none`; its SARIF joins Semgrep's as a second run, counts kept per scanner.
  - Recommendation mode (`recommend.py`, `agents/advisor.py`, Task 040, D0.2): `run --advise` /
    `scan --advise`. A read-only ADVISOR writes the text; code sets the confidence ceiling, priority,
    the "advice, not a verified fix" label and discloses any failed fix attempt. Stored as
    `recommendation.created` audit entries; evidence pack counts them separately. Optional GitHub
    issue per tenant (`recommendation_issues`, off by default; needs Issues: write).
  - Compliance evidence bundle (`compliance.py`, `python -m autosp compliance-export`, Task 042,
    Phase B1): verified, merged fixes mapped to SOC 2 / ISO 27001 controls from
    `config/compliance_controls.toml` (no mapping in code); every file carries the "supporting
    evidence only, not a certification or audit opinion" disclaimer; mapping marked pending
    compliance-advisor review until the founder confirms; manifest of file hashes; audited.
  - Pilot evidence pack across a tenant's assessments (`evidence_pack.py`,
    `python -m autosp evidence-pack`, Task 034); escalation reasons come from the
    `finding.closed` audit entry (state + notes, recorded since Task 034).
  - Cost ledger and cost report (`cost.py`, `cost_report.py`; dev-model usage unpriced).
  - Speed metrics (`speed.py`, `python -m autosp speed`, Task 044, Phase A1): stage durations from
    audit-log timestamps, autosp time and human-waiting time reported separately; median/p90 only
    at n >= 10; shown in the job report, evidence pack and cost report.
  - Evidence pack view (`evidence_html.py`, Task 050, Phase A5): an executive summary in every
    pack, `--assessment` to filter, and a static HTML page written with the `.md` and `.json` from
    the same data. Inline CSS only: no JavaScript, forms or network requests, and links only to
    GitHub PRs. A filtered page says so.
  - Provider failures (Task 048): every retry is audited with its real status (`provider.retry`).
    An exhausted provider stops only the finding in progress (INTERRUPTED); after 3 in a row the
    rest are marked not started. `python -m autosp resume` restarts unfinished findings from RED,
    within the assessment's recorded scope. Never automatic.
  - Per-job results (`job_records`, migration 0007, Task 049): append-only snapshots, latest per
    job is its current result. Reports, retention, evidence pack, compliance export, assessment
    export, false-closure audit and rollback read these. The `findings` row is the finding's
    identity plus the latest event anywhere; no per-job logic reads it. `autosp backfill-records`
    fills history from report files with proof, and marks the rest `not-recoverable`.
  - Notifications (`notify.py`, Task 047, Phase A2): per-tenant opt-in, off by default. Fixed
    templates only, every value pattern-checked, no action links. `Notifier` interface with one
    adapter, Slack incoming webhooks (https://hooks.slack.com only, no redirects, one retry). Sent
    after state is saved; failures are audited and never block. One message per PR.
  - Root-cause grouping (`grouping.py`, Task 046, Phase A3): per-tenant `grouping`, off by
    default. Findings of one class in one enclosing function share BLUE and regression; RED and the
    Tri-Gate stay per finding. Members the patch doesn't verify are split with reasons and re-run
    alone once. One PR, one approval, one merge per group (`job_groups`, migration 0006); retention
    and rollback act on the whole group. Shared work is recorded under the group id and split
    equally in the ledger, marked "shared". JavaScript (Task 114, D-121): `node/functions.py` finds
    the functions with the pinned Semgrep, and `node/own_line.py` sends a member to a human when its
    test turns out to prove another line.
  - Rollback (`rollback.py`, `python -m autosp rollback`, Task 045, Phase A4): a revert PR for a
    merged fix (and its merged regression test) built from GitHub's recorded trees; refuses the
    whole rollback if any file changed since; creates refs only, never merges. A human merge of
    the exact revert makes the job ROLLED_BACK and reopens the finding (`confirmed`, reason
    "rolled back"); reports stop counting it as a verified fix.
  - False-closure sampling and human verdicts (`false_closure.py`, Task 024).
- **Not built yet:** a dashboard, DAST/Snyk OSS adapters, durable workflows,
  hosted deployment (see ROADMAP "Post-launch").

## Three planes (logical from day one; first release = modular monolith + worker processes)
| Plane | Responsibility |
|---|---|
| Control | policy, identity, scope, scheduling, state, budgets, authorization |
| Execution | ingestion, agent tasks, builds, tests, retests (ephemeral, sandboxed) |
| Evidence | immutable findings, logs, patches, test results, reports |

Policy is enforced in code outside the LLM, so a model cannot override scope, permissions or the merge gate.

## Components and trust boundaries
- API/Project service: authenticated control plane.
- Orchestrator: deterministic workflow controller (not a free-form agent); LLMs may recommend, code decides.
- Ingestion adapters: Semgrep, Snyk, ZAP -> one finding schema. Read-only, tool-scoped.
- RED agent: reproduces and confirms a finding with evidence. No repo write, no unrestricted network, no prod creds.
- BLUE agent: minimal patch in a disposable workspace only. Cannot touch verifier, policy, audit, scope, merge gate.
- Test runner: ephemeral isolated worker.
- Verifier: independent policy/evidence path. Outcomes: VERIFIED_FIXED, NOT_FIXED, REGRESSION,
  INCONCLUSIVE, NEEDS_HUMAN_REVIEW.
- Merge gate: human approval, non-bypassable by agents.
- Artifact store (tenant-scoped, S3-compatible) and append-only audit log.

## Data flow
scanner output -> adapter -> normalized Finding -> triage (suppressions logged with reason) -> RED ->
BLUE patch -> tests -> retest -> Tri-Gate verifier -> MERGE_REVIEW -> human approval -> COMPLETED -> report.

## Tri-Gate verification
1. Exploit-defeat retest: the original reproducer must fail against the patch.
2. Adversarial mutation re-probe: automated exploit variants must also fail.
3. Regression and lint audit: customer suite passes; static analysis finds no new high-confidence issue.
A verified result only lets the merge gate present the patch to a human.

### Implemented today (src/autosp/verifier/trigate.py, Task 010, SQLi)
- XSS (CWE-79) Gate 2 since Task 031 / D-041: a code-owned, context-aware rule
  (verifier/xss_oracle.py) instead of RED's assertions; see D-041.
- SQLi (CWE-89) Gate 2 since Task 033 / D-042: query-shape invariance (verifier/sqli_oracle.py):
  RED's test re-run with `sqlite3` statements recorded; the payload may only ever be a bound
  parameter. No observable SQL -> RED-assertion variants, labelled as a fallback everywhere.
- Gate 1: RED's test (loaded by artifact hash, integrity-checked) must still fail on the original
  and pass on the rebuilt patched tree; otherwise NOT_FIXED, or INCONCLUSIVE if it no longer reproduces.
- Gate 2: each payload in verifier/payloads/cwe89.txt is substituted (via `ast`) into RED's SQL-ish
  string literals; every variant must pass. No corpus or no literal -> N/A -> NEEDS_HUMAN_REVIEW.
- Gate 3: Task 009 regression must PASS, and an `ast` diff audit rejects removed public functions,
  stubbed functions (unconditional/constant-only returns) and string-built SQL reaching execute().
  It covers methods, nested functions and functions under if/try too (Task 062). Code directly in
  a module or class body is not audited.
- Precedence NOT_FIXED > REGRESSION > INCONCLUSIVE > NEEDS_HUMAN_REVIEW > VERIFIED_FIXED. Only
  VERIFIED_FIXED moves to MERGE_REVIEW; NOT_FIXED/REGRESSION retry (or escalate when the budget is
  spent); the rest escalate. Result stored as JSON in Finding.verification_record.
- Gate 3 re-scan (src/autosp/verifier/rescan.py, Task 025, D-039): pinned Semgrep CE image and
  rules (verifier/rules/) scan the original and patched trees in the sandbox (network none,
  read-only, non-root). Hits are keyed by (rule, file, enclosing function). Still reported ->
  NOT_FIXED; new ERROR hit -> REGRESSION; scanner error -> NEEDS_HUMAN_REVIEW; finding not detected by
  our rules -> "n/a" (stated in report and PR body). JavaScript compares the exact finding by its line
  (exact_match.py, Task 111, D-118); a doubtful match -> NEEDS_HUMAN_REVIEW, and so is a strictly
  checked sort column, JavaScript only (js_allowlist.py, Task 115, D-122). Record: image digest, rules sha256, hit counts.
- Dependency-upgrade osv re-scan (src/autosp/verifier/osv_rescan.py, Task 026, D-040): pinned
  osv-scanner, offline in the sandbox, a per-scan copy of the local OSV PyPI database (35 MB, ~0.1 s
  to copy; no sandbox-policy exception). Alias groups compared; still reported -> NOT_FIXED; new
  advisory on the upgraded version -> NEEDS_HUMAN_REVIEW; stale/missing database -> NEEDS_HUMAN_REVIEW.

## State machine (implemented in state_machine.py)
CREATED -> SCOPE_VALIDATION (-> INGESTION | REJECTED) -> INGESTION -> TRIAGE (-> INVESTIGATION | COMPLETED)
-> INVESTIGATION (-> REMEDIATION | CLOSED_INCONCLUSIVE) -> REMEDIATION (-> TESTING | ESCALATED) -> TESTING (-> RETEST | REMEDIATION | ESCALATED)
-> RETEST -> VERIFICATION (-> MERGE_REVIEW | REMEDIATION | ESCALATED) -> MERGE_REVIEW (-> COMPLETED | REJECTED).
FAILED and CANCELLED are reachable from any non-terminal state. Terminal: COMPLETED, FAILED, CANCELLED,
REJECTED, CLOSED_INCONCLUSIVE, ESCALATED, ROLLED_BACK, INTERRUPTED. Two exits from a terminal state
exist: COMPLETED -> ROLLED_BACK (Task 045), only with the human who merged autosp's revert PR, and
INTERRUPTED -> CREATED (Task 048), only through `autosp resume`. INTERRUPTED is reachable from any
non-terminal state and means a provider failure stopped the job, not anything about the code.

Enforced in code and covered by tests:
- MERGE_REVIEW requires verification == VERIFIED_FIXED.
- MERGE_REVIEW -> COMPLETED requires a HumanApproval with a non-blank approver.
- COMPLETED -> ROLLED_BACK requires a HumanApproval (the login that merged the revert PR).
- VERIFICATION cannot jump to COMPLETED.
- Remediation attempts are capped (default 3); exhaustion means escalate, never a fabricated pass.

## Finding model
See `models.py`. Beyond the blueprint's fields it keeps `source_tool`, `cost_to_close`,
`suppression_reason` (suppression needs a reason, finding retained) and `model_provenance`.

## Sandbox phasing
- Local MVP / design partners: Docker, non-root, resource limits, restricted caps, disposable volumes, isolated network.
- Paid beta: ephemeral per-job workers, egress allowlists, per-job credentials, no shared writable workspace.
- Scaled hosted: evaluate dedicated VMs / microVMs only once volume justifies cost.
Non-negotiable at all stages: no Docker socket, no host credential mounts, block cloud metadata and internal
ranges, short-lived least-privilege per-tenant credentials, scanned content is untrusted.

### Implemented today (src/autosp/sandbox/docker_runner.py)
Enforced in code before docker is invoked (SandboxPolicyError), tested in tests/test_sandbox_policy.py:
user 65532, --cap-drop ALL, no-new-privileges, --read-only + size-limited noexec /tmp tmpfs, memory/
swap/CPU/PID limits, wall-clock timeout (container force-removed), --rm, single workspace bind mount
(read-only unless requested; test runs, Task 057: that copy read-only at /src, copied into a fixed
256 MiB tmpfs at /workspace that dies with the container, autosp_red/ and autosp_verify/ read-only
on top, network always none), mounts outside the workspace or naming docker.sock/.aws/.ssh/.docker/
.kube/.config/gh/.git-credentials rejected, network `none` or an `autosp-int-*` network verified as
--internal via docker network inspect, egress allowlists rejected (deny all) until a proxy exists.
Proven against a real daemon in tests/test_sandbox_docker.py (required in CI, skipped locally only
when Docker is down).

### Test runner and image (Task 053, D-047; src/autosp/testplan.py)
Every stage that runs tests (RED, BLUE, regression gate, Tri-Gate, retention) takes one TestPlan:
runner (unittest or pytest), Python minor version (3.10-3.14) and arguments. Operator settings come
first (config/tenant_policies.toml, per tenant and per `[tenant."<id>".repo."owner/name"]`, or `run`
flags), then the repo's `.python-version`, then `requires-python`, then 3.11; anything else is
refused before any model call. Images are `autosp-python:3.X-<inputs hash>`, built locally by
scripts/setup-test-images.sh from a digest-pinned base plus hash-pinned pytest, run with
`--pull never`. Both parsers (unittest_output.py) give the same counts; under pytest only an
assertion failure counts as a failure, so a crashing RED test never reaches E2. RED writes
unittest.TestCase classes in both modes, because the Gate 2 rules drive those.
A run's own database (D-051, D-105) is at `db` on a per-run `--internal` network, or (Task 109, D-116)
at `localhost` with no network when the operator sets the address and login the suite hard-codes.
`test_setup` commands run in the same container before the tests; their failure is an error result
that no parser reads. `test_memory_mb` raises the 768 MB limit, to 4096 at most.

### Customer dependencies (Task 054, D-048; src/autosp/deps.py)
Off unless the operator sets `dependencies` for a repo ("auto": uv.lock, else requirements.txt; or a
list of files). Once per run, before any model call: the lock is parsed strictly on the host
(exact `name==version` pins with sha256 hashes only; options, URLs, VCS, paths, ranges and unhashed
pins refused with the line), uv.lock first converted by `uv export --frozen` in the autosp-uv image
with network `none`, seeing only pyproject.toml and uv.lock. autosp renders the requirements pip
reads. The test image is probed (network `none`) for its wheel tags. Fetch is the one sandbox run
with a network (`run_fetch`, bridge; every other control unchanged): `pip download` with fixed
flags `--isolated --no-deps --only-binary=:all: --require-hashes --index-url
https://pypi.org/simple` and the image's tags, sees no repo. Every file is re-hashed against the
lock and stored in one cache shared by tenants (~/.cache/autosp/wheels/<sha256>/, written
atomically, re-hashed on every read); a run the cache can serve whole uses no network. Unpack
installs the wheels with network `none` into an `autosp-deps-*` directory, which every test run
mounts read-only at /deps (PYTHONPATH). Audit: `dependencies.prepared` (lock sha256, each wheel).
BLUE may not write dependency files (requirements*.txt, requirements/*.txt, uv.lock, poetry.lock,
Pipfile, Pipfile.lock): refused in its write_file tool, then checked again in pipeline.py before
the regression gate. Dependency-upgrade jobs (remediate_deps) run without /deps for now.

## Storage (implemented today, Task 011)
- PostgreSQL via psycopg 3, plain SQL in migrations/ applied by src/autosp/db/migrate.py.
- Every tenant-owned table has tenant_id + FORCE ROW LEVEL SECURITY. The app works as role
  autosp_app (no superuser, no BYPASSRLS) with the tenant set per transaction (tenant_session).
- audit_log: per-tenant sha256 hash chain, UPDATE/DELETE blocked by trigger and privileges,
  verify_chain() detects edits/deletes/reordering. Newest-row deletion needs external anchoring
  (S3 Object Lock) later.
- merge_approvals is append-only; COMPLETED requires an approval for the exact patch hash.
- State changes and their audit entries commit in one transaction (transition_and_persist).
- Raw scanner bytes are referenced by sha256 (raw_reports.s3_key reserved); not stored in Postgres.
- finding_assessments (Task 028, migration 0004) links each finding to every assessment that
  reported it; exports list findings through it. findings.assessment_id means the FIRST assessment
  that reported the finding. Migrations that read across tenants must run as a role that bypasses
  RLS (0004 refuses otherwise).
- triage_decisions.assessment_id (Task 029, migration 0005): set for every new decision; legacy rows
  were backfilled only where the audit log proves the assessment, and any left NULL appear in
  exports as "assessment unknown", never attributed to an assessment.

## Intended stack (not yet built)
FastAPI, PostgreSQL, Redis queue, Temporal-style durable workflow, Tree-sitter, S3-compatible storage,
SSO/SAML, tiered model routing behind a swappable abstraction. Frontend (Next.js) is deferred.

## Operational requirements still to design
Post-merge rollback/incident procedure tied to the finding record.
