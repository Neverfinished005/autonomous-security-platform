# autosp v2: Phased Prompts

Read `docs/BLUEPRINT_V2.md` first. This file gives the order of work and the exact instruction for each phase.
Do NOT start a phase until the founder sends "Start Phase X" in chat. A phase file in the repo is not permission.

## Where things stand (2026-12-04)

- Done: D0.1 built-in scanning, D0.2 recommendation mode (frozen again after); Phase A (A1-A5,
  complete 2026-11-05); B1 compliance export (built, awaiting founder approval).
- Built by the team, **not yet verified with Docker**: Task 051 read-only web dashboard
  (`dashboard/`, `python -m autosp dashboard`) and Task 052 GitHub sign-in for it (D-046). Merged to
  main via PR #1. Open: `verify.sh` with Docker, CI doesn't build the frontend, and whether the
  GitHub App is public or private (`config/github_app.json` says private; sign-in needed public).
- Next, in order: "Finish the dashboard" below, then Phase P (partner readiness and the Python
  widening), which comes from section 7 of docs/product-gaps-and-roadmap.md. Phases B2+, C, D and E
  wait until Phase P's real-repo measurement (P5) is in.

## Standing rules for every phase

1. For each feature: write a brief in `tasks/NNN-*.md`, STOP, and wait for approval. Build only after approval.
2. Record any new or amended decision as a new `D-xxx`. Never edit an existing decision.
3. Migrations are their own STOP, with a `pg_dump` of the dev database first.
4. Push only through `scripts/push.sh`, unpiped. Fix red CI before anything else.
5. Free-tier model only on testapps and autosp-test. Label outputs "dev model, not for pricing".
6. After each feature: update PROGRESS, the decisions index, the architecture doc and `docs/ROADMAP.md`.
7. Flag any scope change, conflict with an existing decision, or need for a new external account before acting.
8. At the end of each phase: a short phase report (what's done, what's deferred, reliability results, open questions).
9. Only one session works on autosp at a time. If another session or teammate is pushing or running tests on the same machine, stop and tell the founder.
10. Start Docker Desktop before `verify.sh`; a run with Docker down fails by design. Pull first (`git pull --ff-only`): teammates push to the same main.
11. Dashboard changes also need `npm install && npm run build` in `dashboard/` to pass, until CI builds it.

---

## Finish the dashboard (Tasks 051 and 052)

Trigger: founder says "Finish the dashboard".

```
Read AGENTS.md, PROGRESS.md, tasks/051-web-dashboard.md and tasks/052-dashboard-github-signin.md. Standing rules in docs/V2_PHASED_PROMPTS.md apply.
1. With Docker running, run bash scripts/verify.sh and paste the real output. Fix any failure at its root cause; tick the open acceptance criteria only on real output.
2. Brief (tasks/NNN-*.md, then STOP): add the dashboard's npm build and tsc to CI and verify.sh, without slowing the Python suite.
3. List for me the decision on the GitHub App being public vs private (config/github_app.json says private; sign-in from another account needed public), with the risks of each. Don't change it.
4. Run the dashboard on the dev database's real assessments and give me the URL and anything it shows wrongly, for my review.
```

## Phase P: Partner readiness and the Python widening

From section 7 of docs/product-gaps-and-roadmap.md (stages 1-3). Trigger: founder says "Start Phase P"
or "Start P<n>". Founder items (paid key, counsel template, production App, AWS, partner) run alongside;
P1-P5 don't need them. P6 needs the AWS account and the key.

```
Start Phase P<n> from docs/V2_PHASED_PROMPTS.md. Read AGENTS.md, PROGRESS.md and section 7 of docs/product-gaps-and-roadmap.md first. Standing rules apply. One brief at a time; STOP for my approval before building.
```

- **P1 (steps 19-20, L2 + L6): test runner.** Configurable test command per tenant/repo; pytest runner and result parser beside unittest (testing.py, unittest_output.py and every user of DEFAULT_TEST_COMMAND: agents/red.py, verifier/trigate.py, retention.py); RED prompt and baseline guard for pytest; `pytest.ini` protected in policy.py; Python version from `requires-python` / `.python-version`, one digest-pinned image per minor version, unknown versions refused. No third-party installs in P1; the sandbox stays network `none`.
- **P2 (step 18, then 21): dependencies.** Decision record first, no code: wheels only, hash-checked, fetched through a PyPI-only proxy in a step that runs no customer code; the test sandbox gets the wheelhouse read-only and keeps network `none`. Build only after I approve the decision and the brief.
- **P3 (step 22, U3): `autosp check-repo`.** Runs the unpatched suite in the sandbox, no model calls, says pass or exactly why not.
- **P4 (steps 11, 14, 15, 25-27): ease of use and trust.** `doctor --live` (signed relay ping + one model call), tenant by name and per-repo defaults, `tenant show` and installation unmap/re-route, the partner limits sheet, a one-page security overview, IDOR labelling and higher audit sampling.
- **P5 (steps 23-24, L4): real-repo measurement. Gate.** 3-5 public Flask/Django/FastAPI apps, paid model, 5 runs per class, published with failures. If reproduction on real code is poor, fixing that comes before anything else.
- **P6 (steps 9-10, 12-13): hosting.** Deploy per Task 036, re-run the baselines on the paid model, a stored authorization record (migration STOP), the hosted worker so no customer code is on a laptop. The dashboard (051/052) moves to the host behind TLS.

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

Trigger: founder says "Start Phase C", after Phase P's P5 measurement. C3 has its own trigger (see below).
Then, per section 7 of the gaps doc: Postgres test sidecar and psycopg/SQLAlchemy SQL capture, and
lockfile upgrades (reusing P2's wheelhouse) come before more classes.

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
