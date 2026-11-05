# Demo runbook

Status: DRAFT, for founder review (2026-11-05). For the founder running a live autosp demo on
JA7M1N/autosp-test, a public repo with a deliberate SQL injection.

Run everything from the autosp repo root. Use Git Bash unless a step says PowerShell. Set this once:

```bash
T=19914b7f-c4b8-47a0-8f03-186c40eca376   # dev tenant
A=demo-$(date +%Y%m%d)-1                 # new id per run: raise the number if you run again
```

## 1. The day before: rehearse and make the fallback
**The fallback doesn't exist until you do this.** Today's only pages show a rolled-back fix.

1. Do the whole of sections 2 and 3, recording your screen.
2. After the merge, generate the page (section 3, step 6) **before** anything is rolled back, and
   copy it somewhere safe. A page is a snapshot, so it keeps showing the merge.
3. Restore the target (section 5).
4. Watch that the follow-up PR opens in the rehearsal. Since the artifact-folder fix, that step has
   only been tested against a fake GitHub.

## 2. Pre-demo checklist (start 30 minutes before)
1. **Stop the machine sleeping.** Plug in. A sleeping laptop stops the relay and the run.
2. **Docker.** It has stopped by itself repeatedly, cause not yet known. Start Docker Desktop, then:
   ```bash
   docker ps --format '{{.Names}} {{.Status}}' | grep autosp-dev-postgres
   ```
   Check it again just before you start. Everything below needs it.
3. **Relay, in its own PowerShell window**, so it doesn't end with any other session:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\dev-webhook.ps1 -Port 8080
   ```
   Leave it open, and expect `listening on http://127.0.0.1:8080/github/webhook`. If the port is
   taken, an older relay is running: close it first, so the new one runs the current code.
4. **Doctor.** Expect `0 failed`. The one `SKIP`, `model provider`, is normal: doctor makes no live
   model call.
   ```bash
   uv run python -m autosp doctor
   ```
5. **Relay test delivery.** It sends a signed test through smee, so it also proves the webhook secret
   matches. It prints no secrets.
   ```bash
   uv run python - <<'PY'
   import hashlib, hmac, json, os, time, urllib.request
   from autosp import envfile
   envfile.load()
   body = json.dumps({"zen": "relay check"}, separators=(",", ":")).encode()
   sig = hmac.new(os.environ["AUTOSP_GITHUB_WEBHOOK_SECRET"].encode(), body, hashlib.sha256)
   req = urllib.request.Request(os.environ["SMEE_URL"], data=body, method="POST", headers={
       "Content-Type": "application/json", "X-GitHub-Event": "ping",
       "X-GitHub-Delivery": f"relay-check-{int(time.time())}",
       "X-Hub-Signature-256": f"sha256={sig.hexdigest()}"})
   print("sent:", urllib.request.urlopen(req, timeout=10).status)
   PY
   ```
   **Pass:** the relay window shows `POST http://localhost:8080/github/webhook - 202`. A `401` means
   the secret doesn't match; nothing showing means the relay isn't connected.
6. **Model provider.** One small live call on the free tier. It can wait up to 2 minutes on rate
   limits, so a long pause isn't a failure.
   ```bash
   uv run python - <<'PY'
   from autosp import envfile
   envfile.load()
   from autosp.agents import providers
   from autosp.agents.model_client import Message, ModelRequest
   r = providers.from_env()("red").complete(ModelRequest(
       "red", "Call the finish tool.", (Message("user", "Finish now."),), ("finish",)))
   print("model ok:", r.provider, r.model)
   PY
   ```
7. **The target is vulnerable, and the checkout matches it.** Expect `1` from the second command. A
   `0` means the fix is on main: restore it first (section 5).
   ```bash
   git -C ../autosp-test checkout main && git -C ../autosp-test pull --ff-only
   grep -c "name + \"'\"" ../autosp-test/app/db.py
   ```
8. **On screen and ready:** the terminal, `autosp-test` PRs on GitHub, your Slack test channel, and
   the fallback page and recording.

## 3. The live run
| # | You do | You show | Say |
|---|---|---|---|
| 1 | Open `app/db.py` on GitHub | Line 15 builds SQL from a string | A real, deliberate bug in a test repo |
| 2 | Run the command below | The scanner output, then the result | autosp finds it, reproduces it, fixes it, then checks the fix independently |
| 3 | Wait for `MERGE_REVIEW` | Slack: "autosp opened a verified fix for human review" | autosp stops here. It never merges |
| 4 | Open the PR | The diff, patch hash and each gate | The evidence is on the PR, and the test that proved the bug is its own |
| 5 | Approve, then merge | The relay window; Slack: "A verified autosp fix was merged" | Approval is bound to this exact commit |
| 6 | Run the page command below | The follow-up PR, then the page | The merged fix also earns a lasting regression test |

**Step 2, the run.** One earlier run on this repo took about 80 seconds, but rate limits can stretch
it to several minutes.

```bash
uv run python -m autosp run --scan --repo ../autosp-test --tenant $T --project autosp-test \
  --assessment $A --authorization owner-test-repo-demo --cwes CWE-89 \
  --github-repo JA7M1N/autosp-test --base-branch main
```

**Step 6, the page.** Open the `.html` it names by double-clicking.

```bash
uv run python -m autosp evidence-pack --tenant $T --assessment $A --out artifacts/evidence/demo-page
```

**On the page, point to:** findings in against PRs opened, the three gates, the measured time with
autosp's time apart from review time, and the audit chain status.

**Optional:** close the loop with a rollback (section 5).

## 4. Saying it accurately
- **Say:** "verified on the tested scope", and "supports evidence for a security review".
- **Never say:** secure, certified, compliant, or that a fix is guaranteed.
- **Dev model.** This runs on a free-tier model on our own test repo. No customer code goes to the
  free tier. The page's dev-model label stays on it: don't quote its time or cost as product numbers.
- **Limits you may be asked about:**
  - Python and unittest only for now.
  - SQLi, XSS, IDOR and dependency upgrades only.
  - Reliability numbers come from small test apps, not real customer code.
  - Hand audits of verified fixes haven't started: the page shows 0 audited.

Written for a technical reviewer, such as an engineering lead. **For a non-technical buyer, soften
how these are put, never what they say:** say "a test that proves the bug, then proves the fix" for
gates and RED, skip patch hashes and the audit chain's head hash, and say "a trial model" for dev
model. Keep the limits and "supports evidence for" as they are.

## 5. Restoring the target afterwards
This puts the vulnerable code back through autosp's own rollback. Merge any open follow-up test PR
first, so the revert removes the test too.

```bash
uv run python -m autosp rollback --tenant $T --job job-$A-f-d842f0e9dabbf9ea7bd3 --reason "demo reset"
```

Review and merge the revert PR yourself, then Slack shows "rolled back". The job id above assumes the
finding id stays the same: it has on every run so far. If it differs, use the id the run printed, as
`job-<assessment>-<finding id>`.

## 6. If something goes wrong
**Rule:** if there's no PR after 5 minutes, or a step fails twice, switch to the fallback. Don't debug
in front of the audience.

| What you see | What it means | What to do |
|---|---|---|
| Long pause, retries in the log | Free-tier rate limit | Wait, up to the 5 minutes |
| `INTERRUPTED` in the output | The provider ran out of retries | Fallback. Afterwards: `uv run python -m autosp resume --tenant $T --assessment $A --repo ../autosp-test --github-repo JA7M1N/autosp-test`. Only tested with scripted failures so far |
| `CLOSED_INCONCLUSIVE` | RED couldn't reproduce it. It happens: 2 of 15 in one run set | Say so; it's the honest outcome and no PR opens. Re-run with a new `$A`, or fallback |
| `rejected: checkout is not at...` | Stale checkout | Step 7 of the checklist, then re-run |
| Database or sandbox errors | Docker stopped | Restart it, wait for Postgres, re-run with a new `$A` |
| The merge doesn't show in Slack | Relay down, or merged before it was up | Check the relay window. **Before merging, always glance at it.** A delivery missed while it was down can be redelivered from the GitHub App's Advanced settings (not yet tried on this setup) |
| No follow-up PR | The report's line "No regression-test PR: ..." says why | Skip that step |

**The fallback:**
1. Say plainly that you're switching to a recording, and why. A provider limit on a free-tier model
   isn't a product failure, and calling it live would be untrue.
2. Play the rehearsal recording.
3. Open the pre-generated page. It shows the date it was generated, so don't present it as today's
   run.
4. Offer a live run later, if that's useful.
