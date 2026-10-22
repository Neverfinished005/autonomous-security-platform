# Task 040: recommendation mode (Phase D0.2)

Status: IN PROGRESS (approved 2026-10-22: model-written text with code-capped confidence/priority;
scope as listed; issues off by default; failed fixes disclosed, never re-suggested as sound). Code
done; measurement next.
Window: Phase D0 (docs/BLUEPRINT_V2.md). Depends on: 003, 005, 034, 038, 039.

## Goal
For findings autosp can't fix with proof, tell the team exactly what to change. Each one gets a
structured recommendation: what's wrong, why it matters, the specific change, and its priority. It
is held to the same honesty as a verified fix, and is never presented as one (D-044).

## Which findings get a recommendation
- **Not fixable by autosp:** findings triaged out as `unsupported_class`, i.e. any CWE outside
  SQLi, XSS, IDOR and dependencies. For example, the CWE-489 finding in the first live run.
- **Fix attempted but not verified:** jobs ending
  - ESCALATED (NOT_FIXED or REGRESSION after the retry budget, BLUE gave no acceptable patch,
    NEEDS_HUMAN_REVIEW, which since D-045 includes a hollow Gate 2, or budget exceeded);
  - or CLOSED_INCONCLUSIVE (RED couldn't reproduce).
- **Not:** findings suppressed as duplicates, out of scope, or below the severity floor. Those
  already have their own recorded reason, and advising on out-of-scope code would act outside the
  recorded scope.

## What a recommendation contains (fixed structure)
`finding_id`, `class`, `location`, `what_is_wrong`, `why_it_matters`, `change` (the file or
function and the approach, e.g. "use a parameterized query in find_user()"), `priority`,
`confidence`, `confidence_basis`, `evidence` (the scanner rule and source, RED's tier and its tool
log, the gate results if a fix was tried), and the fixed label
**"Advice, not a verified fix. autosp did not prove this change works."**

## Who writes it, and how confidence stays honest
- **A new ADVISOR agent stage.** It has read-only tools (`read_file` inside the job's disposable
  workspace, `finish(...)`), uses the same untrusted-data delimiting as RED and BLUE, and has no
  write, test or network tools. It produces the text fields.
- **Code sets the confidence ceiling, not the model.** The model may pick a level at or below it,
  never above:
  - **high:** only if RED reproduced the finding (E2) **and** the location is a specific line;
  - **medium:** a scanner finding at a specific location without a reproduction, or a fix that
    reached the gates but failed;
  - **low:** everything else (E0/E1, no precise location, an unsupported class with no rule we
    know).
  - A low-confidence recommendation **says so plainly** in its first line ("Low confidence: ...").
- **Code sets priority** from the scanner severity and whether it was reproduced. The model
  doesn't set it.
- The model never sees the gates' internals or corpus (same rule as BLUE).

## Delivery
- **Report and evidence pack:** a "Recommendations (advice, not verified fixes)" section. The pack
  counts recommendations separately and never adds them to the verified totals.
- **`autosp scan`:** add `--advise` to produce recommendations for what was found, without any fix
  attempt.
- **GitHub issue: optional and OFF by default** (founder, 2026-10-22). It's a per-tenant policy,
  `recommendation_issues = "off" | "on"` in config/tenant_policies.toml. Turning it on requires the
  App's **Issues: write** permission (not requested today); without it, the attempt is recorded as
  an error, never silent. Never a code PR.
- **Storage:** a `recommendation.created` audit entry with the full recommendation and its content
  hash. No migration. The evidence pack and reports read from the audit log.

## Decisions needed from you
1. **Model-written text with code-capped confidence and priority (I recommend this), or templates
   only.** Templates only means fixed per-CWE text, cheaper, and no model, but generic ("use
   parameterized queries") with no file-specific change.
2. **Scope as listed above (I recommend it):** unsupported-class plus not-verified jobs, but not
   duplicates, out-of-scope or below-floor findings.
3. **Model use:** free tier on testapps only, as always. On customer code, recommendations need the
   paid model (D-038), the same as fixes. The ADVISOR call count and cost are recorded like RED's
   and BLUE's.

## Tests
- **Unit (fake model):**
  - the structure is enforced, and a missing field is rejected;
  - confidence above the code's ceiling is lowered, and a low-confidence one starts with "Low
    confidence:";
  - priority comes from code;
  - the label is always present;
  - an ADVISOR attempt to call a write/network tool is rejected (allowlist);
  - prompt-injection text in the finding stays inside the untrusted block.
- **Pipeline (real Docker and Postgres, fake models):**
  - an unsupported-class finding gets a recommendation;
  - a hollow-Gate-2 IDOR job (D-045) gets one too;
  - a verified job gets none;
  - an out-of-scope finding gets none;
  - the evidence pack shows recommendations in their own section, not in the verified counts.
- **Issues:** the policy is off by default and no GitHub call is made; "on" without the permission
  is a recorded error; "on" against the fake GitHub opens exactly one issue and never a PR.

## Measurement
- Free tier, testapps only:
  - recommendations for the 2 RED-E1 cases from the reliability runs;
  - the hollow-Gate-2 IDOR jobs;
  - one unsupported-class finding.
- There's no automated quality metric. I review each by hand against the finding, and the note
  states that this is one reviewer's judgement.

## Files to touch
- src/autosp/agents/advisor.py (new), src/autosp/recommend.py (new: selection, ceilings, structure,
  delivery)
- src/autosp/pipeline.py, src/autosp/cli.py (`scan --advise`), src/autosp/report.py,
  src/autosp/evidence_pack.py
- src/autosp/tenant_policy.py, config/tenant_policies.toml (`recommendation_issues`)
- src/autosp/github/ (issue creation, used only when the policy is on)
- docs/architecture.md, docs/onboarding-runbook.md (A5/A7), tests/test_recommend.py (new)

## Acceptance
- Every unsupported-class or not-verified finding in scope gets a recommendation, or a recorded
  reason why not.
- No recommendation is ever labelled, counted or delivered as a verified fix. Confidence and
  priority come from code, and low confidence says so plainly.
- GitHub issues are off by default, and no new permission is needed unless a tenant turns them on.
- No migration. `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
DAST and the AI pentester (D0.3/D0.4, frozen), auto-applying any recommendation, and ticket systems
(Phase B3).
