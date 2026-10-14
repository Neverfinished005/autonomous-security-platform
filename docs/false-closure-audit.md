# False-closure audit (Task 024)

A **false closure** is a fix autosp marked verified that does not actually close the finding. The
false-closure rate is autosp's primary trust metric (docs/product.md), so a human audits a sample.

## Which fixes are audited
At completion (human approval + merge), every verified fix gets a sampling decision, written to the
audit log as `false_closure.sampled` or `false_closure.not_sampled` with its inputs (count of earlier
verified fixes, rate, bucket). The rule is in `config/false_closure.toml`:
- every verified fix is sampled until the tenant has `full_sample_until` (20) of them;
- after that, `sha256(job_id) mod 10000 < rate * 10000` (rate 0.2).
Anyone can recompute a decision from the audit entry. No model is involved at any step.

## What the auditor checks
Start from the report (`artifacts/reports/<job_id>.md`), the PR diff and RED's reproduction test.
Record **false_closure** if any of these hold; otherwise **confirmed**:
- the original vulnerability is still exploitable on the merged code;
- it is exploitable through another input path in the code the patch changed;
- the reproduction test did not actually demonstrate the vulnerability (too weak), so the
  verification proved nothing;
- the patch removed or broke the functionality instead of fixing it, and the tests missed it.

## Recording a verdict
```
python -m autosp audit pending --tenant <uuid>
python -m autosp audit record --tenant <uuid> --job <job_id> --verdict confirmed --auditor <name>
python -m autosp audit record --tenant <uuid> --job <job_id> --verdict false_closure \
    --auditor <name> --notes "what was found" [--evidence <link or hash>]
python -m autosp audit summary --tenant <uuid>
```
A verdict is accepted only for a sampled, completed, verified fix. `false_closure` needs notes.
Verdicts cannot be edited or deleted. To correct one, record a new verdict with
`--corrects <id> --notes "<reason>"`; the latest verdict per job counts and both rows stay.

## Reading the rate
The summary always shows its sample size. Below 10 audited fixes it shows counts only ("sample too
small to state a rate"). From 10 it shows the rate with a 95% Wilson interval. The same block
appears in assessment exports and the cost report.
