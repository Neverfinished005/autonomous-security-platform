# autosp v2: Phased Prompts

Read `docs/BLUEPRINT_V2.md` first. This file gives the order of work and the exact instruction for each phase.
Do NOT start a phase until the founder sends "Start Phase X" in chat. A phase file in the repo is not permission.

## Standing rules for every phase

1. For each feature: write a brief in `tasks/NNN-*.md`, STOP, and wait for approval. Build only after approval.
2. Record any new or amended decision as a new `D-xxx`. Never edit an existing decision.
3. Migrations are their own STOP, with a `pg_dump` of the dev database first.
4. Push only through `scripts/push.sh`, unpiped. Fix red CI before anything else.
5. Free-tier model only on testapps and autosp-test. Label outputs "dev model, not for pricing".
6. After each feature: update PROGRESS, the decisions index, the architecture doc and `docs/ROADMAP.md`.
7. Flag any scope change, conflict with an existing decision, or need for a new external account before acting.
8. At the end of each phase: a short phase report (what's done, what's deferred, reliability results, open questions).

---

## Phase D0: Discovery and recommendations (the founder's white-hat vision)

This is the founder's original vision: find vulnerabilities, then fix-with-proof or recommend. It adds a discovery layer in front of the existing fix-and-verify core. Read section 2a of the blueprint (authorization and legality) before any attack work.

Trigger (D0.1 + D0.2): founder says "Start Phase D0". These two can start during the pilot freeze; they're static-only and high value.

```
Start Phase D0.1 and D0.2 from docs/BLUEPRINT_V2.md. Standing rules apply.
D0.1 built-in scanning first: autosp runs Semgrep and osv-scanner itself in the existing sandbox and feeds results into the current ingest path; keep customer-supplied SARIF/JSON working too. A run with no findings is reported honestly, never as "clean/secure".
Then D0.2 recommendation mode: for findings it can't auto-fix or that fail verification, produce a structured recommendation (what's wrong, why, the specific change, severity), labelled as advice not a verified fix, in the report and evidence pack, and optionally as a GitHub issue (never a code PR).
One brief at a time; wait for my approval on each. Free-tier model on testapps only; label outputs dev model.
```

Trigger (D0.3 attack mode): founder says "Start Phase D0.3" AND a counsel-reviewed authorization template exists AND a named staging target is provided.

```
Start Phase D0.3 from docs/BLUEPRINT_V2.md, following section 2a (authorization and legality) exactly.
Before any network request: enforce in code that a run is refused unless an authorization record names the exact target for this tenant; staging by default; production only if explicitly named; scope checked at runtime; mandatory rate limit and hard stop; every probe audited.
Use OWASP ZAP (pinned, sandboxed) plus guided probing against the authorized staging target, then route confirmed findings into the fix-and-verify pipeline or recommendation mode. Brief the authorization-enforcement design FIRST, as its own task, and stop for my approval before building any probing.
```

Trigger (D0.4 AI pentester): founder says "Start Phase D0.4" AND a decision record sets its limits.

```
Start Phase D0.4 from docs/BLUEPRINT_V2.md. First draft the decision record setting the AI pentester's limits for my approval. Same authorization, scope-enforcement, rate-limit, hard-stop and audit rules as D0.3, applied to every step. A human reviews its findings before any result is shared. Do not build until I approve the decision and the brief.
```

## Phase A: Pilot support

Trigger: founder says "Start Phase A". Can start during the pilot freeze, because it supports partner readiness.

```
Start Phase A from docs/BLUEPRINT_V2.md (A1 to A5). Follow the standing rules in docs/V2_PHASED_PROMPTS.md.
Order: A1 speed metrics, A4 rollback, A3 root-cause grouping, A2 notifications (Slack adapter only; design the interface so WhatsApp can be added later, but don't build it), A5 evidence pack polish.
One brief at a time; wait for my approval on each. Test A4 rollback live on autosp-test and stop at the revert PR so I can review it.
Tell me before A2 what you need from me to test Slack.
```

## Phase A+: WhatsApp notifications

Trigger: founder has the Meta Business account and WhatsApp Business number ready.

```
Add the WhatsApp adapter for A2 notifications, using the Meta WhatsApp Business Cloud API. Same rules as the Slack adapter: summary and link only, no approve/merge actions, no code or secrets in messages, per-tenant opt-in, failures never block the pipeline. Brief first. Credentials go in .env; never print them.
```

## Phase B: Sales hooks

Trigger: founder says "Start Phase B", normally once at least one design partner is active.

```
Start Phase B from docs/BLUEPRINT_V2.md (B1 to B3). Standing rules apply.
Order: B1 compliance evidence mapping, B2 backlog burn-down mode, B3 ticket integrations (Jira first, then Linear).
For B1: keep control mappings in a config file, and every export must state it is supporting evidence, not certification. Mark the mapping "pending compliance advisor review" until I confirm it.
For B3: tell me before building what test workspaces you need.
```

## Phase C: Coverage

Trigger: founder says "Start Phase C". C3 has its own trigger (see below).

```
Start Phase C1 and C2 from docs/BLUEPRINT_V2.md. Standing rules apply.
C1: one vulnerability class per brief, in this order: command injection, path traversal, SSRF, unsafe deserialization. Each needs a vulnerable test app, attack list, code-owned Gate 2 rule, known-bad fixes that must be rejected, and a 5-run free-tier baseline. Report each class before starting the next.
C2: dependency reachability after the first two C1 classes. "Unknown" is a valid result; never drop an unreachable advisory silently.
```

C3 trigger: a JS/TS design partner is likely, or founder decision.

```
Start Phase C3 from docs/BLUEPRINT_V2.md. First the language-pluggable refactor as its own brief: Python behaviour must be unchanged and the full suite green. Then JS/TS support, SQLi and XSS first, with the same gates and a free-tier baseline on a new JS/TS test app.
```

## Phase D: Workflow expansion

Trigger: founder says "Start Phase D".

```
Start Phase D from docs/BLUEPRINT_V2.md. Standing rules apply.
D1 PR-time fixing first: never push to a developer's branch without explicit per-tenant opt-in. Then D2: a code-host abstraction brief, then GitLab, then Bitbucket. Tell me what test accounts you need before building each host.
```

## Phase E: Trust-gated autonomy and pricing

Trigger: founder says "Start Phase E" AND a paid model key is active AND the founder has written the auto-merge decision.

```
Start Phase E from docs/BLUEPRINT_V2.md. Standing rules apply.
E1 opt-in auto-merge: first draft the decision record for my approval, amending the merge-gate decisions, with the eligibility rules and preconditions from the blueprint. Default OFF. Do not build until I approve the decision AND the brief. Any false closure in the class must auto-disable it for that tenant.
E2 public benchmark: paid production model only, methodology published with the results.
E3 billing-events ledger: usage reports only, no payment provider.
```

## Never build (from the blueprint, section 2)

Runtime response actions (isolating machines, blocking IPs, ending logins, changing cloud resources), after-hours autonomous modes, live network maps, or any real-time attack-response claims. If a request seems to need one of these, stop and ask.
