# Task 041: recommendation honesty fixes (D0.2 follow-up)

Status: APPROVED to build (founder, 2026-10-23: "brief first, then build"). Freeze lifted for this
task only; afterwards D0 stays frozen. Depends on: 040.

Fixes the two problems from the Task 040 hand review (docs/reliability/2026-10-23-recommendations.md).

## 1. Unreadable code means low confidence (#7: advice about a file that doesn't exist)
- **Code decides readability, not the model.** The finding's file (its location without the line
  number) must exist inside the repository copy, and must not have had every ADVISOR read of it
  rejected.
- If it fails either check:
  - confidence is capped at **low**, whatever the model asks;
  - the text opens with: "autosp could not read the referenced code; this advice is based only on
    the scanner's description.";
  - the recommendation records `code_readable: false`.
- Otherwise it records `code_readable: true`, and also whether the ADVISOR actually read the file
  (`target_read`).

## 2. The ADVISOR sees the attempted patch and must engage with it (#6)
- **What it gets:** when a fix was attempted, the ADVISOR's context includes BLUE's diff (untrusted
  data, capped at 8,000 characters) plus the recorded reasons it failed. It still never sees the
  verifier's corpus or internals.
- **Engagement is required, enforced in code:** the ADVISOR's text must address the attempt,
  checked by the words "attempt", "tried" or "previous". If its first `finish` doesn't, the code
  defers it once with "your recommendation must say how it relates to the fix autosp attempted",
  like RED's nudges. If the second still doesn't, the recommendation is **refused**, audited, and
  nothing is shown.
- **A suggestion identical to the failed patch is labelled, not refused.** It counts as identical
  if either:
  - the ADVISOR says so (a new `same_as_attempt` field), or
  - code finds any added line of the failed patch (at least 15 characters, whitespace-normalized)
    inside the suggested change.

  Then the change is prefixed "Same approach as the attempted fix, which did not pass
  verification:" and `matches_attempted_fix: true` is recorded.
- I chose label over refuse because the attempt can fail for reasons that aren't the change's
  fault, as with #6, where the gate was hollow. Hiding it would also hide information.

## Kept
The "every prompted stage has tool schemas" test. The ADVISOR's `finish` schema gains the optional
`same_as_attempt` boolean.

## Tests
- **Readability:** a missing file gives low confidence, the prefix and `code_readable: false`; this
  holds even if the model asks for high. An existing file gives `code_readable: true`.
- **Engagement:** an attempt that isn't engaged with gets one deferral. Engaging on the second
  `finish` is accepted; failing to engage twice is refused and audited.
- **Labelling:** a change containing the patch's added line is labelled; `same_as_attempt: true` is
  labelled; a different change isn't labelled.
- **Context:** the diff is in the ADVISOR's context, inside an untrusted block.

## Re-run (free tier, testapps only)
- **#7:** the same CWE-489 finding, with `app/main.py` missing.
- **#6, recreated, because the original job's BLUE diff was never stored:** RED is scripted to
  write the hollow IDOR test (`PAYLOAD` unused); real BLUE patches, D-045 gives NEEDS_HUMAN_REVIEW,
  and the real ADVISOR advises with the diff.
- Both are judged against the same four criteria as in Task 040.

## Acceptance
- #7 comes back low confidence, says the code couldn't be read, and records `code_readable: false`.
- #6 addresses the attempted fix in its own text, and is labelled if it repeats the patch.
- No migration. `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.
