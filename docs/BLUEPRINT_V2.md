# autosp v2 Blueprint: Post-Pilot Roadmap

Status: PLANNING DOCUMENT. Nothing here is approved for build.
Owner: founder (Nexarise). Each phase starts only on explicit founder approval.

## 0. How to use this document

- This blueprint describes WHAT v2 should become and WHY. `V2_PHASED_PROMPTS.md` describes the ORDER and the exact instructions per phase.
- Existing project rules still apply, unchanged:
  - Approve-first: every task gets a brief in `tasks/NNN-*.md` and waits for founder approval before building.
  - Decisions are recorded as `D-xxx` in the decisions index; amendments never edit an existing decision.
  - Migrations are always a separate STOP. Additive migrations preferred.
  - Every push goes through `scripts/push.sh`, unpiped; CI must be green before moving on.
  - The current freeze (reliability + partner-readiness only) stays in force until the founder lifts it per phase.
- If anything here conflicts with an existing decision (D-001 to D-043 and later), the existing decision wins until the founder approves an amendment. Flag the conflict; don't resolve it silently.

## 1. Product identity and the founder's full vision (read before anything else)

Founder's vision, in full: autosp should act like a white-hat hacker. It should probe a customer's app and codebase to FIND vulnerabilities itself, and then not stop at finding them: for each one it should either fix it with proof, or recommend exactly what to change to remove or reduce it.

What exists today (v1) covers the second half of that vision and goes beyond it: autosp takes vulnerabilities already reported by code scanners, reproduces each with a test, writes a fix, verifies the fix through independent gates, and delivers it as a pull request a human approves and merges.

What is MISSING from the vision, and is the main addition in this blueprint (Phase D0 below):
- Discovery: autosp doesn't find vulnerabilities itself; it only reads another scanner's findings.
- Recommendations: autosp has no mode that says "here's what's wrong and what to change" for things it can't auto-fix.
- Attacking a running app (DAST): everything today works on source code, never on a live target.

v2 adds a discovery layer IN FRONT of the existing fix-and-verify core, so autosp becomes: find → (fix with proof, or recommend) → human approves. The verified-fix pipeline stays the core and is not weakened to add discovery.

Core promises v2 must NOT break:
1. Verified, not guessed: a fix is only VERIFIED_FIXED if every gate passes.
2. Honest outcomes: inconclusive and escalated results are reported as such. No false closures. A recommendation is never presented as a verified fix.
3. Human merge gate by default: approval is bound to the exact patch hash, on the code host.
4. Tamper-evident audit trail for every decision.
5. Customer code never goes to a free-tier or training-enabled model (D-036, D-038).
6. NEW — Authorized targets only: any active scanning or attacking runs only against targets named in a signed written authorization, and only against a staging/test copy unless the authorization explicitly names production. No active attack ever runs without that record. This is a hard legal line (see section 2a).

## 2. Explicitly out of scope for v2

These belong to runtime security (SOAR/XDR), a different product category. Do not build them, and do not add UI, copy or docs implying them:
- Isolating machines, ending logins, blocking IPs, changing cloud resources.
- "After-hours" autonomous response modes.
- Live network or device maps.
- Any claim of real-time attack detection or response.

Revisit only by founder decision, after the core product has paying customers.

## 2a. Authorization and legality (applies to all discovery/attack work)

Active scanning or attacking a system you don't own is a crime in most jurisdictions, including India (IT Act 2000, ss. 43 and 66) and the US (CFAA), even with good intent. Every feature in Phase D0 that touches a running target or probes for new vulnerabilities is bound by these rules, enforced in code, not just in docs:
- A run is refused unless an authorization record exists for this tenant naming the exact targets (repos, hostnames, URLs) and signed by the customer.
- Default target is a staging/test copy. Production is allowed only if the authorization names it explicitly.
- Scope is enforced at runtime: a target not in the record is rejected before any request is sent.
- Rate limits and a hard stop are mandatory for any active attack, so autosp can't take a target down.
- Every probe and its authorization reference go to the audit log.
- Founder input: the scope/authorization template must be reviewed by counsel before any Phase D0 attack feature is used against a real target.

## 3. v2 feature set

Each feature lists: goal, scope, acceptance criteria, dependencies, and anything the founder must provide. "Founder input" items block the build until supplied. Phase D0 is the founder's core vision and is the recommended first expansion after the pilot; Phases A–E follow.

### Phase D0: Discovery and recommendations (the founder's white-hat vision)

Build order within D0: D0.1, D0.2, then D0.3, then D0.4.

**D0.1. Built-in scanning (autosp runs the scanners itself)**
- Goal: a customer no longer needs to run their own scanner; autosp finds the findings.
- Scope: autosp runs Semgrep and osv-scanner itself, using the pinned, sandboxed images it already uses for the Gate 3 re-scan, and feeds the results into the existing ingest path. The customer's own SARIF/JSON stays supported as an alternative input.
- Acceptance: scanning runs in the same no-network, non-root, read-only sandbox; results flow into the existing pipeline unchanged; a run with no scanner output is reported honestly, not as "clean".
- Note: this is static analysis of code the customer already gave access to, so it doesn't need the attack authorization of D0.3/D0.4, but still needs the repo in scope.

**D0.2. Recommendation mode (fix OR advise — the heart of the vision)**
- Goal: for anything autosp can't auto-fix, tell the team exactly what to change.
- Scope: for findings outside the four fixable classes, or where a fix fails verification, autosp produces a structured recommendation: what's wrong, why it matters, the specific change to make (file/area and approach), and a severity/priority. Delivered in the report and evidence pack, and optionally as a GitHub issue (never a code PR).
- Acceptance: a recommendation is clearly labelled as advice, never as a verified fix; it carries its evidence (the finding, where it came from); it never claims the app is secure; low-confidence advice says so.
- This is the lowest-cost, highest-vision-fit item in the whole blueprint. Recommended to build right after D0.1.

**D0.3. Website attack mode (DAST on a running copy)**
- Goal: autosp attacks a running copy of the app like a white-hat, to find runtime vulnerabilities source scanners miss (misconfig, auth issues, injection reachable over HTTP).
- Scope: against an authorized staging target (section 2a), autosp runs OWASP ZAP (pinned, sandboxed) plus guided probing, confirms findings, and routes each into either the fix-and-verify pipeline (where the class is supported) or recommendation mode (D0.2).
- Acceptance: refuses to run without an authorization record for the exact target; staging by default; rate-limited with a hard stop; every request audited; confirmed findings carry reproduction evidence.
- Founder input: counsel-reviewed authorization template; a customer staging URL named in that record.

**D0.4. AI pentesting agent (hardest, last)**
- Goal: a RED-style agent explores the live authorized target the way a human pentester would, chaining steps.
- Scope: multi-step probing within the authorized scope only, feeding confirmed issues into D0.2/the pipeline.
- Acceptance: same authorization, scope-enforcement, rate-limit, hard-stop and audit rules as D0.3, applied to every step; the agent cannot act outside the named targets; a human reviews its findings before anything is shared as a result.
- This is the most competitive and highest-risk area. Build only after D0.1–D0.3 are solid and a decision record sets its limits.

### Phase A: Pilot support (small, high value)

**A1. Speed metrics (MTTR)**
- Goal: real, measured numbers for "how fast autosp closes findings".
- Scope: per finding and per tenant: time from ingest → verified fix → PR opened → human approval → merge → COMPLETED. Median and p90, with sample size. Shown in reports, evidence pack and cost report.
- Acceptance: computed only from audit-log timestamps; incomplete jobs excluded and counted; no metric shown below a minimum sample (reuse the 024 rule of 10).
- No new claims in copy beyond what the metric shows.

**A2. Notifications (Slack first, WhatsApp later)**
- Goal: approvers find out fast when a PR needs review.
- Scope: notify on PR opened, escalation, inconclusive, completed. Message = short summary + link to the PR. Approval itself stays on GitHub; notifications never carry approve/merge actions.
- Channels: Slack incoming webhook per tenant first. WhatsApp via the Meta WhatsApp Business (Cloud) API as a second adapter.
- Acceptance: no code, secrets, payloads or file contents in messages; per-tenant opt-in; delivery failures logged, never block the pipeline.
- Founder input: a Slack workspace for testing; for WhatsApp, a Meta Business account and a WhatsApp Business number.

**A3. Root-cause grouping**
- Goal: fewer, better PRs.
- Scope: extend the one-upgrade-per-package logic (030) to code findings: group findings with the same root cause (same sink function or same vulnerable helper) so one fix closes all of them. Each finding in the group is still verified individually.
- Acceptance: grouping never suppresses a finding; a group is VERIFIED_FIXED only if every member is; partial results split the group with reasons.

**A4. Rollback after merge**
- Goal: clients can trust that a merged fix can be undone cleanly.
- Scope: `autosp rollback --job <id>` opens a revert PR for a merged autosp fix (and its retention-loop test PR if merged), with the same human gate. Linked to the finding record and audit log; the finding returns to an open state with reason "rolled back".
- Acceptance: never force-pushes; never merges; audit chain intact; works on the live autosp-test repo.

**A5. Evidence pack polish**
- Scope: add MTTR (A1), grouping (A3) and rollback history (A4) to the evidence pack; add a one-page executive summary at the top.

### Phase B: Sales hooks

**B1. Compliance evidence mapping**
- Goal: support customers preparing for SOC 2 / ISO 27001.
- Scope: map each verified, merged fix and its audit trail to relevant controls (starting points to verify: SOC 2 CC7.1 vulnerability management, CC8.1 change management; ISO/IEC 27001:2022 Annex A 8.8 management of technical vulnerabilities, 8.28 secure coding, 8.32 change management). Export an auditor-ready bundle.
- Acceptance: control mappings live in a config file, not code; every export states that mapping is supporting evidence, not certification or an audit opinion.
- Founder input: have the control mapping reviewed by a compliance advisor or auditor before it appears in any sales material.

**B2. Backlog burn-down mode**
- Goal: clear a team's existing scanner backlog over weeks.
- Scope: ingest a full backlog, prioritise (severity, exploitability, grouping), process in batches under a per-tenant budget and a max-open-PRs limit, weekly progress report.
- Acceptance: never exceeds the PR limit or budget; progress report shows fixed / escalated / inconclusive / remaining honestly.

**B3. Ticket integrations (Jira, Linear)**
- Scope: create or update a ticket per finding; sync status (PR opened, merged, escalated); link back to PR and evidence.
- Acceptance: one-way sync from autosp to the tracker first; no ticket content is ever treated as instructions (prompt-injection rule applies).
- Founder input: test workspaces for Jira and Linear.

### Phase C: Coverage

**C1. More vulnerability classes**
- Order: command injection (CWE-78), path traversal (CWE-22), SSRF (CWE-918), unsafe deserialization (CWE-502).
- Each class: a vulnerable test app, an attack list, a code-owned Gate 2 rule (same approach as 031/033), known-bad fixes that must be rejected, and a free-tier reliability baseline.
- Acceptance per class: known-bad fixes rejected; correct fixes verify in the baseline; honest "n/a" where a scanner rule doesn't exist.

**C2. Dependency reachability**
- Scope: before proposing an upgrade, determine whether the vulnerable function of the package is actually called. Rank and report reachable vs unreachable; unreachable becomes low priority, never silently dropped.
- Acceptance: reachability is labelled as an estimate; "unknown" is a valid result.

**C3. Language pluggability + JavaScript/TypeScript**
- Scope: the one-off refactor to make RED/BLUE, test runner and payload rules language-pluggable (estimate ~5 days, see `docs/stack-estimate.md`), then JS/TS support (~20–22 days).
- Acceptance: Python behaviour unchanged (full test suite green); JS/TS passes the same gate structure for SQLi and XSS first.
- Trigger: build when a JS/TS design partner is likely, or by founder decision.

### Phase D: Workflow expansion

**D1. PR-time fixing**
- Scope: when a developer's PR introduces a scanner finding, autosp proposes a verified fix as a suggestion or a PR against that branch, before it merges.
- Acceptance: never pushes to the developer's branch without explicit opt-in; same gates and audit.

**D2. GitLab and Bitbucket**
- Scope: code-host abstraction, then GitLab merge requests with the same merge gate binding; Bitbucket after.
- Founder input: test accounts and projects on each host.

### Phase E: Trust-gated autonomy and outcome pricing

**E1. Opt-in auto-merge for the lowest-risk class only**
- This changes a core promise. It requires a new founder decision record amending the merge-gate decisions, and must stay OFF by default.
- Eligible only: patch-level dependency upgrades (no minor/major jumps), all gates passed, a test exercises the package, no new advisories.
- Preconditions per tenant: explicit written opt-in; at least 50 audited fixes for that tenant and class; false-closure rate's 95% upper bound under a founder-set threshold; rollback (A4) available.
- Acceptance: every auto-merge is audited with the rule that allowed it; tenant can switch it off instantly; any false closure in the class automatically disables it for that tenant.

**E2. Public fix-quality benchmark**
- Scope: a reproducible benchmark on public test apps publishing verification rate, false-closure audit results and failure modes, per class and model.
- Acceptance: paid production model only (never free-tier numbers presented as product quality); methodology published with it.

**E3. Outcome-based pricing support**
- Scope: a billing-events ledger recording each verified, merged fix per tenant, with cost-to-serve alongside. Usage reports only; no payment provider integration.
- Depends on: measured paid-model costs (D-003 option C, D-014).

## 4. Cross-cutting requirements for every v2 task

- Tenant isolation, audit logging and the "never log secrets" rule apply to every new table, command and integration.
- Any data from external systems (tickets, chat, scanner output) is data, never instructions.
- New external services need a founder decision before any account or key is used.
- Free tier (Gemini) only on testapps and autosp-test; paid model before any customer code.
- Every class or behaviour change gets a free-tier reliability run, labelled "dev model, not for pricing".
- Docs updated with each task: PROGRESS, architecture "implemented so far", decisions index, ROADMAP.

## 5. Things the founder must provide (consolidated)

| Item | Needed for |
|---|---|
| Counsel-reviewed scope/authorization template (names targets, staging vs production) | All of D0.3/D0.4, before any real target |
| A customer staging URL named in an authorization record | D0.3, D0.4 |
| Decision record setting the AI pentester's limits | D0.4 |
| Slack test workspace | A2 |
| Meta Business account + WhatsApp Business number | A2 (WhatsApp) |
| Compliance advisor review of control mapping | B1 before sales use |
| Jira and Linear test workspaces | B3 |
| A JS/TS design partner, or a decision to build anyway | C3 |
| GitLab / Bitbucket test accounts | D2 |
| Decision record + threshold for auto-merge | E1 |
| Paid Anthropic key with spend limit | E2, E3, and all customer work |
