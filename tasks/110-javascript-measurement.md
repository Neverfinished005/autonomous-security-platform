# Task 110: Measure autosp on real JavaScript repos

Owner: founder (JavaScript pack). Status: APPROVED IN PART (founder, 2026-12-28): section 7 with fake responses, and section 9 step 3. **Step 3 is done:** docs/reliability/2026-12-28-task-110-free-preparation.md. **Section 9 steps 4 to 6 are ON HOLD: no budget.** No model has been called. Follows Task 056. JavaScript only: Java is Yug's, TypeScript is Rudra's.

## 1. Goal
Find out how often autosp fixes a vulnerability in a real JavaScript repo, how often it is wrong, and what a run costs. So far the JavaScript pack has only run with scripted model answers on our own test apps.

## 2. Repos
All work is on local copies, at these commits. Nothing is pushed, opened or sent to the owners.

| Repo | Commit | Kind | check-repo |
|---|---|---|---|
| A: testjavascript/nodejs-integration-tests-best-practices | 2117875 | Express, Sequelize, Postgres, Jest | READY only as a copy with its lock refreshed (Task 107): 50 tests ran, 12 skipped |
| B: addyosmani/critical | 9220d21 | Library and command line, no server or database | READY narrowed: 48 tests, browser tests left out |
| C: UKForeignOffice/loi-user-service | 8c7164f | Express 5, EJS, Sequelize, Vitest | READY: 149 tests |

- **A's web entry point and its tests are TypeScript.** Only its `.js` files are used (order service, data access).
- **Reports always carry these labels:** "A, refreshed copy" and "B, narrowed".
- check-repo runs again on every copy before any paid run. A copy that isn't READY is out.

## 3. Findings
Two groups, never added together in a total or a percentage.

### 3a. Real findings: none confirmed so far
autosp's own JavaScript rules were run on all three on 2026-12-28 (free, no model):

| Repo | Hits | What they are |
|---|---|---|
| A | 1 | False: `order-service.js:68` builds a web address, not SQL |
| B | 1 | False: `src/detect.js:34` is a log-style message that contains "<body>" |
| C | 8 | `addressController.js:148` is false (a web address). 5 are in browser code (`js/app.js`) and 2 in a bundled jQuery plugin, which the server-side XSS check can't prove |

One more was read by hand: C's `approve-reject-business-service-access.ejs` prints an email address unescaped. Registration's email check rejects `<`, `>` and quotes, so no way to exploit it was found. autosp doesn't scan `.ejs` files.

**Before any paid run,** one wider free search with public Semgrep JavaScript rules, for this internal measurement only, after reading their licence. CodeQL isn't used: autosp's setup covers Python only and D-053 limits it to outreach. A person sorts every hit into real, false or unsupported, with a reason, before any model sees it. Up to 2 real findings go in. **If there are none, the report says "0 real findings",** and nothing planted takes their place in that group.

### 3b. Planted bugs: 6 at most
| ID | Repo | Class | Where |
|---|---|---|---|
| A1 | A | SQL injection, a value | data access, a raw query |
| A2 | A | SQL injection, a sort column (can't be a bound value) | data access |
| B1 | B | Command injection | a helper used by the library |
| B2 | B | XSS | a function that returns HTML |
| C1 | C | XSS | a controller's response |
| C2 | C | SQL injection | a controller or service; needs the Postgres setting switched on for C |

- Each looks like the repo's own code: its style, names and database library. No comment, commit message or file name hints at it.
- Each comes with a normal passing test for the feature, a hidden exploit test and a reference fix (section 5). The last two stay outside the copy.
- **All are committed in a private local repo, with their sha256 values in the results file, before the first model call.** None is changed after that. One that turns out broken is reported as broken, not swapped.
- **Free proof before paying:** the copy is still READY; the exploit test fails on the bug and passes on the reference fix; a scripted run takes the reference fix to VERIFIED_FIXED and a known-bad fix to NOT_FIXED. A bug that can't get through this is reported as a limit of autosp.
- The scanner's result for each is recorded. If our rules miss one, the finding is supplied as SARIF and marked "missed by our scanner".

## 4. Runs
- **5 runs per finding, 30 runs at most.** Real findings take places first; planted bugs are dropped in the order A2, B2.
- Each run starts from a fresh copy, with the same model, settings and commit of autosp. Runs stop at MERGE_REVIEW: `autosp run` without `--github-repo`.
- **Every run that starts counts,** and the denominator is always 5:

| Result | Counted as |
|---|---|
| VERIFIED_FIXED, and section 5 agrees | Correct fix |
| VERIFIED_FIXED, and section 5 disagrees | **Wrong fix**: stop everything |
| NEEDS_HUMAN_REVIEW | Sent to a human, not a success |
| NOT_FIXED, REGRESSION, recommendation only | Not fixed, with the gate that stopped it |
| RED didn't reproduce it | Not reproduced |
| Cost cap, time limit, model refusal, provider error, crash | Its own row, never left out |

- A run lost to a provider outage may be repeated once. Both are reported, and the first still counts.
- If autosp's code changes part-way, every finding starts again, and the old results are still reported.
- Recorded per run: commit, settings, evidence tier, each gate's result and rule, attempts, calls, tokens, cost, time, patch sha256.

## 5. Is a "verified" fix really correct?
autosp's own gates are what is being measured, so they can't be the proof. For every VERIFIED_FIXED:
1. **Hidden exploit test.** Written before the runs, never in the copy or a prompt. It must fail on the bug and pass on the patch, with attack strings that aren't in autosp's own lists.
2. **Hidden behaviour test.** Normal inputs, including quotes, spaces and non-English letters, give the same results as the original feature.
3. **The repo's full suite,** run outside autosp.
4. **A person reads every patch** and asks the four questions in docs/false-closure-audit.md: still exploitable, exploitable another way, weak reproduction, feature broken. The founder reads all of them. Someone who didn't plant the bug reads at least one per finding.

Any "no" makes it a wrong fix. For a real finding, 1 and 2 are written after sorting and before its first run.

The other direction is checked too: every patch that autosp rejected or sent to a human goes through 1 to 3, to count **good fixes it turned away**. The `autosp audit` command only takes merged fixes, so verdicts go in the results file.

## 6. Model, cost and limit
- **Model:** one current Opus-class model for every run and both agents, with no advisor and no switching. The exact name is agreed with the founder and recorded in the results.
- **Price:** $4 per million input tokens and $20 per million output tokens (list price on 2026-12-28).
- **Estimate, not measured:** 16 calls a run, 12,000 tokens in and 1,500 to 3,000 out per call, gives **$1.25 to $1.75 a run, or $38 to $53 for 30 runs**. No paid run has ever been made, so this could be well off.
- **Limits:**
  - $3 a run, set with `--max-cost-usd 3`, which autosp checks before every model call. 30 runs can't pass $90.
  - **$100 in total, hard.** Up to $10 of it is for the connection check and repeats. No run starts if money spent plus $3 would pass $100.
  - A second lock outside autosp: a separate API workspace for this task with a $100 spend limit.
- **After the first 2 runs, stop** and give the founder the real cost and a new estimate. They count as results.

## 7. Needed before paying (a separate, small pull request)
**Points 1 to 3 are built (D-117) and tested with fake responses only,** so whether a current model really works is not yet known. Point 4 waits for the model choice.

**Before this, autosp couldn't use the current Opus or Sonnet models.** This comes from Anthropic's documentation and our code; no call was made.
1. autosp forces a tool call on every request (`tool_choice: any`), and those models reject that with an error. It has to ask in the prompt instead, and handle an answer with no tool call.
2. autosp treats any answer without a tool call as "finished". A refusal or a cut-off answer must be recorded as what it is, or the results would be wrong.
3. Thinking can't be turned off on these models and counts towards autosp's limit of 8,192 output tokens a call, so cut-off answers must be visible.
4. The chosen model needs a row in config/model_prices.toml. autosp already refuses to run a model it can't price.

This is shared code, so Rudra and Yug are told, and it is tested with fake responses only. Then one paid connection check, a few cents, after the founder approves spending.

## 8. Good enough to show a design partner
All of these, on planted bugs, with real findings shown beside them:
- **0 wrong fixes.** One stops the task: find the cause, fix it, start again.
- At least **18 of 30 runs** end as correct fixes (60%), and at least 4 of the 6 bugs reach 3 of 5.
- At least one bug is fixed in each of the three repos.
- RED reproduces at least 4 of the 6 bugs in 3 of 5 runs or more.
- The typical (median) cost is $3 or less for each correct fix, failed runs included.

With fewer than 30 planted runs, the same shares apply.

**What we could then say:** "On copies of three public JavaScript repos, with bugs we planted, autosp fixed X of 30 and none of the fixes it verified was wrong." **What we couldn't say:** that it never gets one wrong. With 20 correct fixes and no wrong ones, the true error rate could still be about 15%. Without a real finding we also can't say it fixed a real vulnerability. If the bar is missed, the result is an internal list of what to fix.

## 9. Order of work
1. Founder approves this brief. **Done, up to step 3.**
2. The pull request in section 7. Fake responses only.
3. Free, once step 2 is merged: check-repo, the wider search and sorting, plant and prove the bugs, write the hidden tests, commit them all. **Done 2026-12-28:** 6 of 6 known-bad fixes rejected, 3 of 6 correct fixes verified. A2, B2 and C1 are limits of autosp until its checks change.
4. **ON HOLD: no budget.** Founder approves spending and adds the key. Connection check, then the first 2 runs, then stop for the cost.
5. **ON HOLD: no budget.** The remaining runs, one finding at a time.
6. **ON HOLD: no budget.** Section 5 checks, the report in docs/reliability/, PROGRESS.md.

## 10. Not in this task
- Pull requests or messages to the repos' owners. If a real vulnerability is confirmed, the founder decides separately how to report it privately.
- Java, TypeScript, Babel, Redis, repos D and E, dependency upgrades, browser code, `.ejs` scanning.
- Improving prompts or gates to get a better number. Problems found become follow-ups.

## 11. Risks
- **We know where the bugs are.** Planting and hidden tests are finished first, and a second person reads patches.
- **The repos are public,** so the model may have seen them. It hasn't seen the planted bugs.
- **Six bugs in three repos is a small sample.** The report gives counts first, percentages second.
- **C2 needs a database C's own suite doesn't use.** If the free proof fails, it is reported as a limit.

## 12. Questions for the founder
Answered 2026-12-28: 1 and 2 wait for a budget; 3, the founder asks Rudra or Yug; 4, yes. The Gemini free tier is not used instead: Task 058 showed it gives no useful signal.

1. Is $100 in total and $3 a run right?
2. Is an Opus-class model right? A Sonnet-class one costs half as much, but this should measure what customers would get.
3. Who is the second reader? Suggested: Rudra or Yug, about an hour.
4. Is the bar in section 8 right?
