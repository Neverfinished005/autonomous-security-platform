# Task 053: check the dashboard in the light theme and on a phone

Status: FIXED IN THE BROWSER, NOT YET VERIFIED (2026-12-03). `bash scripts/verify.sh` not run.

## Goal
The two layouts Tasks 051 and 052 left unchecked work as the desktop dark theme does.

## Plan
1. Walk the views in the light theme at 1366x820.
2. Walk the views at 375x812 (emulated in a browser, not a real phone).
3. Fix what is broken.
4. Rebuild and re-check.
5. `bash scripts/verify.sh`.

## Acceptance criteria
- [x] Light theme, desktop: overview, proof, audit log, search panel and "What this covers" are
      readable.
- [x] Phone: no sideways scroll on the five sample findings.
- [x] Phone: the label beside the dial ("patch", "no patch", "new pin") is not cut off.
- [x] Phone: the opened limitation note closes on a tap elsewhere or Escape.
- [x] Phone: the replay links have a touch target at least 40px tall (44px).
- [ ] `bash scripts/verify.sh` passes.

## Also in this task (2026-12-09)
- Backdrop cut from four ridges to one low ridge, chosen by the founder from a set of calm options.
  Checked on the sign-in screen in both themes at 1366x820.
- Proof dial (ProofMatrix.tsx): the patch line is elastic (a held variant dents it and it springs back;
  one that got through tears it, edges lifted, pieces drifting up). The dial takes keyboard focus as a
  slider: arrows step through the variants, Home/End jump, Enter or Space replays the selected one, and
  a focus frame marks the column. The draw loop sleeps once the dial is still (0 frames when idle).
  Checked with sample findings in a browser; not yet on real records.

## Not covered
- A real phone. Print summary in either theme. The sign-in screen on a phone.
