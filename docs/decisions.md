# Decisions

Status: DECIDED or OPEN. OPEN items need the founder; do not assume an answer in code or docs.

Recent (2026-10-14/15): D-038 no paid model key for now; D-039 Gate 3 Semgrep re-scan; D-040 osv
re-scan for dependency upgrades; D-040a one upgrade per package; D-041 XSS Gate 2 rule; D-042 SQLi
Gate 2 rule; D-043 retention loop; D-044 (2026-10-22) find, then fix-with-proof or recommend
(amends D-010, revisits D-015); D-045 Gate 2 must exercise the code under test. Amendment chain for verification: D-012 -> D-012a
(dependencies) -> D-039, D-040,
D-040a, D-041, D-042, D-045.

## OPEN
- None.

## DECIDED
- **D-001 ICP phase (DECIDED 2026-10-14).** Phase 1: 20-150 engineer Series A-C companies with no
  AppSec headcount and a near-term compliance trigger. Revisit Phase 2 (75-500 employees, VP Eng +
  CISO) after 100+ measured assessments and SOC 2 readiness.
- **D-003 Model pricing basis (DECIDED 2026-10-14).** (A) now: Anthropic direct list price in
  config/model_prices.toml, recording cache tokens. (C) once paid runs exist: measured effective price
  (after cache/batch discounts). (B) when hosting starts: compare AWS Bedrock price and model
  availability. (D) per-stage model tiering only after false-closure tracking (Task 024) exists, so
  quality loss is visible. Prices re-checked before any customer price (D-014).
- **D-038 No paid model key for now (DECIDED 2026-10-14).** Until the founder says otherwise: all
  real model runs use the Gemini free tier on testapps/ and JA7M1N/autosp-test only; the Anthropic
  transport stays mocked-test only; no benchmark output is used for pricing. Free-tier runs may
  measure pipeline reliability (verification rate, false closures, failure modes) and are labelled
  dev model. Paid-model work is "deferred: no paid key", not blocked.
- **D-002 Hosting (DECIDED 2026-10-12).** Fully hosted on AWS; encryption in transit/at rest and audit
  logs from day one; SOC 2 readiness after launch. Never send whole repos to a model provider when
  targeted context suffices.
- **D-026 Vulnerability scope (2026-10-12).** Plan SQLi, XSS, dependency upgrades and IDOR (stretch);
  build SQLi end to end through human-approved merge before any other class. See docs/ROADMAP.md.
- **D-027 Timeline (2026-10-12).** Blueprint Days 1-30 / 31-60 / 61-90 compressed into weeks 1-3 / 4-6 /
  7-8 for 3 developers. Design-partner target reduced from 4 to 1 signed + 2-3 in pipeline.
- **D-010 Wedge.** Remediate and verify findings from existing scanners; no ground-up scanner. Reason:
  the discovery market is crowded and well funded; both source blueprints agreed.
- **D-011 Human merge gate.** Verification alone never merges in v1; not configurable. Reason: legal and
  safety exposure from autonomous patches.
- **D-012 Independent verifier.** BLUE cannot self-certify; verifier outcomes include INCONCLUSIVE.
- **D-013 Suppression accountability.** Every triage-discarded finding keeps a stored reason.
- **D-014 Pricing is provisional.** No final price before 100+ measured assessments; set at about 3-5x
  measured cost-per-verified-fix.
- **D-015 Own scanner.** Build only if a measured detection gap justifies it; decided later with data.
- **D-020 Language/tooling.** Python 3.11+, uv, pytest, ruff, mypy. Reason: matches blueprint backend
  recommendation and security-tooling ecosystem.
- **D-021 Stdlib dataclasses, no pydantic for now.** Reason: zero runtime dependencies while the model is
  small; revisit when API validation arrives.
- **D-022 Frontend deferred.** Next.js excluded from verify.sh until it exists.
- **D-023 No MCP / gh / pnpm installed.** Listed as proposals only in docs/tools.md.
- **D-024 verify.sh requires uv** and runs under Git Bash and Ubuntu CI.
- **D-025 Terminal states.** CLOSED_INCONCLUSIVE and ESCALATED are terminal in the state machine for now.
  Revisit when human escalation handling is designed.
- **D-028 REMEDIATION -> ESCALATED (2026-10-12).** BLUE tamper attempts (editing tests, CI/lint/scanner
  config, adding suppression markers, writing outside the workspace) discard the patch and escalate the
  job to a human instead of retrying. Added to the state machine and its exhaustive test.
- **D-029 No test additions by BLUE in v1 (2026-10-12).** BLUE may not touch test paths at all; the
  security regression test is RED's reproduction test, committed later via the retention loop
  (built 2026-10-15: D-043).
- **D-030 TESTING -> ESCALATED (2026-10-12).** When regression fails and the remediation attempt
  budget is exhausted, the job escalates to a human instead of failing silently or retrying.
- **D-031 CodeQL (2026-10-12).** autosp ingests CodeQL SARIF the customer produced; it never runs the
  CodeQL CLI on customer code (CodeQL CLI license restricts use on non-open-source code without GHAS).
- **D-032 Persistence (2026-10-12).** PostgreSQL + psycopg 3 (approved dependency), plain SQL
  migrations, no ORM until schema churn justifies one. Tenant isolation by RLS from day one.
- **D-033 GitHub delivery (2026-10-12).** Private GitHub App with contents/pull_requests/checks write
  and metadata read only (config/github_app.json; admin refused in code). autosp opens a bot-branch PR
  and check run but never merges. COMPLETED requires: verified webhook, non-bot approval on the exact
  commit autosp created, merge reported by GitHub with that same head sha.
- **D-034 Model provider wiring (2026-10-12).** The pipeline and CLI take any `ModelClient` factory
  (`--model-factory module:function`); no provider is hard-coded. CI runs the full pipeline with
  scripted fake models. *Update 2026-10-14:* real transports exist (D-036); Gemini free tier is used
  for development, Anthropic stays mocked until a paid key (D-038).
- **D-012a Dependency-upgrade verification profile (2026-10-13, amends D-012).** For dependency
  upgrades only, Gate 2 (mutation re-probe) is recorded "n/a" (never "pass"), and VERIFIED_FIXED
  requires Gate 1 (vulnerable version no longer pinned, an advisory-listed fixed version pinned) and
  Gate 3 (regression passed AND at least one test imports the package). If no test exercises the
  package, the outcome is NEEDS_HUMAN_REVIEW: report + escalation, no PR. The PR body states that the
  mutation check does not apply and lists which checks passed. D-012 is otherwise unchanged.
- **D-035 Webhook routing (2026-10-13).** GitHub installation id -> tenant via github_installations
  (ids only, operator-written, app read-only). Replay protection persisted in webhook_deliveries.
  Events map to a job only through the stored pull_requests record. Service is stdlib http.server.
- **D-036 Provider layer (2026-10-13).** MODEL_PROVIDER selects gemini (development, free tier) or
  anthropic (before any client work). Free-tier usage is recorded unpriced ('dev model, not for
  pricing'), never $0, and excluded from pricing data; the free tier may only run on testapps/ or
  AUTOSP_DEV_REPO_ALLOWLIST. Transports are thin and swappable; CI uses mocks only.
- **D-037 Installable package (2026-10-13).** `[tool.uv] package = true` with hatchling as build
  backend so `python -m autosp` works outside pytest; no runtime dependency added.
- **D-039 Gate 3 scanner re-scan (2026-10-14, amends D-012 for code classes).** Gate 3 also runs a
  Semgrep CE re-scan of the original and patched trees: pinned image (by digest) and pinned,
  committed rules, inside the sandbox with no network. Original finding still reported -> NOT_FIXED;
  new ERROR-severity finding introduced -> REGRESSION; scanner cannot run -> NEEDS_HUMAN_REVIEW,
  never a pass. If autosp's rules do not detect the finding on the original tree, the re-scan is
  recorded "n/a: not re-checked" (the new-issue check still applies), and reports and PR bodies say
  explicitly that the scanner did not re-check that finding. Dependency upgrades are unchanged
  (D-012a; see Task 026). No CWE-639 rule: a missing ownership check is not a syntactic pattern.
- **D-040 Dependency-upgrade osv re-scan (2026-10-14, amends D-012a).** Gate 1 for dependency
  upgrades also runs osv-scanner (pinned image) on the original and upgraded manifest, offline in the
  sandbox against a local OSV database copy (refreshed by scripts/update-osv-db.sh; older than 7 days
  is an error, never a pass). Advisories compare as alias groups. Finding's advisory still reported
  -> NOT_FIXED; the upgraded version has an advisory the original did not -> NEEDS_HUMAN_REVIEW (no
  PR; a retry cannot fix it, a human picks the version); scanner or database problem ->
  NEEDS_HUMAN_REVIEW; advisory not reported by osv-scanner at all -> "n/a: not re-checked", stated in
  report and PR body, with the manifest check deciding. Gate 2 stays n/a, Gate 3 unchanged.
- **D-040a One upgrade per package (2026-10-14, amends D-040).** osv input becomes one dependency
  finding per (manifest, package, pinned version) carrying every advisory with its affected ranges;
  triage no longer collapses dependency findings by location. The planner picks the smallest listed
  fixed version that no advisory's ranges include; if none exists, or a major-version jump needs
  review under the tenant's policy (config/tenant_policies.toml, default "allow"), the job escalates
  with NEEDS_HUMAN_REVIEW and no PR. Gate 1 and the osv re-scan require every grouped advisory to be
  cleared. Major-version jumps are allowed by default and stated at the top of the PR and report.
- **D-041 XSS Gate 2 rule (2026-10-15, amends D-012 for CWE-79).** Gate 1 is unchanged (RED's test,
  RED's assertions, RED's payload). Gate 2 for CWE-79 no longer uses RED's assertions: a code-owned
  rule (verifier/xss_oracle.py, version recorded per verification) takes the calls in RED's test
  that receive PAYLOAD, renders each with a marker and with every corpus payload inside the sandbox,
  and requires the payload to leave the parsed HTML structure unchanged: no new markup in the body,
  the same attributes (no breaking out of a value), no javascript:/data:/vbscript: in a
  payload-controlled URL attribute, and no payload inside an on* handler or <script>/<style> text.
  No usable entry point -> n/a, NEEDS_HUMAN_REVIEW. SQLi and IDOR keep RED-assertion variants.
- **D-042 SQLi Gate 2 rule (DECIDED 2026-10-15 with the Task 033 brief, amends D-012 for CWE-89).**
  Gate 1 is unchanged. Gate 2 for CWE-89 judges query shape, not RED's assertions: a generated test
  (verifier/sqli_oracle.py, `sqli-queryshape-v1`, version recorded per verification) re-runs RED's
  test body in the sandbox with `sqlite3.connect` wrapped to record every statement and with RED's
  assertions made inert, once with a harmless marker (after a warm-up run) and once per corpus
  payload. A variant passes only if the same statement texts ran in the same order, no statement
  raised a sqlite3 error, and the payload (raw or quote-doubled) is in no statement's SQL text; the
  marker in the baseline's SQL text fails every variant. **No observable SQL** (no statement
  captured, or the marker in no statement's parameters): founder chose option (a), fall back to
  RED-assertion variants with `gate2_rule = "red-assertions (no observable SQL)"`, stated in the
  verification record, the Gate 2 details, the PR body and the report. Only `sqlite3` is captured;
  psycopg/SQLAlchemy capture is backlog.
- **D-043 Retention loop (DECIDED 2026-10-15 with the Task 032 brief; builds D-029's "later").**
  After a fix job reaches COMPLETED, and if the tenant's `retention` policy is `follow_up_pr`
  (default; `off` per tenant in config/tenant_policies.toml), autosp offers RED's test, loaded by
  its content hash, as a regression test in a **separate follow-up PR**
  (`autosp/regression-test/{assessment}/{finding}`, only `tests/autosp/test_<finding>.py` plus
  `__init__.py`), after re-running it in the sandbox on GitHub's merge commit; it must pass there.
  The fix PR, its approval binding (merge_approvals, exact patch hash) and the state machine are
  unchanged; the job stays COMPLETED whatever happens. The follow-up PR gets a check run and the
  same human gate: approvals and merges are recorded as audit entries (`retention.*`), autosp never
  merges. RED's tests ship as written (founder decision 3); the header and PR body say the test
  checks RED's original payload only. No PR -> an audited reason (policy off, hash mismatch, no
  merge commit, re-run failed, no App credentials, error). No model calls.
- **D-044 Product scope: find, then fix-with-proof or recommend (DECIDED 2026-10-22; amends D-010,
  revisits D-015).**
  - **Change.** autosp expands from "fixes findings that other scanners reported" to "finds
    vulnerabilities itself, then fixes each with proof or recommends exactly what to change", via
    Phase D0 of docs/BLUEPRINT_V2.md. Findings from the customer's own scanners stay a supported input.
  - **What does not change.** The verified-fix core and its promises: the independent verifier and
    its gates (D-012 and amendments), the human merge gate bound to the exact patch hash (D-011),
    honest INCONCLUSIVE/ESCALATED outcomes, the hash-chained audit log, and no customer code on a
    free-tier or training-enabled model (D-038). A recommendation is advice: it is never labelled,
    counted or reported as a verified fix.
  - **D-010 amended.** Its reason (the discovery market is crowded and well funded) still holds, so
    autosp does not compete on discovery breadth. Discovery exists to feed the verified-fix-or-
    recommend loop, which stays the differentiator.
  - **D-015 revisited.** Running existing open-source scanners ourselves (Semgrep CE, osv-scanner;
    D0.1) is not building a scanner and needs no detection-gap evidence. D-015 still applies to any
    proprietary detection engine: build one only if a measured gap justifies it.
  - **Staging.** D0.1 (built-in Semgrep + osv-scanner, offline sandbox) and D0.2 (recommendation
    mode) may start after this decision, one brief at a time; they are static, offline and need no
    new GitHub App permission (D0.2's GitHub-issue output is OFF by default; Issues: write becomes a
    prerequisite only for a tenant that turns it on). **D0.3 (DAST) and D0.4 (AI pentesting agent)
    stay frozen.** D0.3 additionally needs, each as its own decision and STOP: a sandbox egress mode
    (today the sandbox refuses any egress allowlist) and a signed authorization-record table naming
    exact targets (a migration); plus a counsel-reviewed authorization template and a named staging
    target (BLUEPRINT_V2 section 2a). D0.4 also needs its own limits decision and a design separate
    from RED (whose tools have no network access).
  - **Honesty rules for discovery.** A scan with no findings is reported as "no findings from these
    scanners and rules", never as "clean" or "secure", and states what was not covered. Coverage is
    thin today (the pinned Semgrep CE packs detect only the SQLi test app, Task 025); outputs say so.
    A recommendation carries a confidence level, and a low-confidence one says so plainly rather
    than implying certainty: D0.2 is held to the same honesty as the verifier holds fixes.
  - **Still out of scope.** Runtime response (BLUEPRINT_V2 section 2): no isolating machines,
    blocking IPs, ending logins, changing cloud resources, or real-time detection claims.
- **D-045 Gate 2 must exercise the code under test (DECIDED 2026-10-22, amends D-042 and D-012;
  Task 039).** A gate that tested nothing can never support VERIFIED_FIXED.
  - If RED's test assigns `PAYLOAD` but never reads it, Gate 2 is n/a, NEEDS_HUMAN_REVIEW
    ("payload not used by RED's test"), for every class, before any variant runs.
  - SQLi query-shape rule: statements captured but the marker in none of them -> NEEDS_HUMAN_REVIEW
    (variants cannot reach the code under test). Only "no sqlite3 statement captured" keeps the D-042
    (a) fallback, labelled `red-assertions (no observable SQL)`.
  - RED is told once at finish when its test defines PAYLOAD without using it (same step budget,
    like the Task 037 deferral).
  - Found in the Task 038 baseline (SQLi run 1: 18/18 "passed" with an unused PAYLOAD).
