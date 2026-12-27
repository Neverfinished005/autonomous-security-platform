# Task 108: Node images with a newer glibc

Owner: founder (JavaScript pack, D-100). Status: approved by the founder 2026-12-27 (D-115), built the same day. Builds on Tasks 100 to 107. Amends D-101 (Node images) and D-112 (native modules). No model call, no paid service.

## 1. Goal
Move autosp's Node 22, 24 and 26 images from Debian 12 (glibc 2.36) to Debian 13 (glibc 2.41). sqlite3 6.0.1's official binary needs glibc 2.38, so autosp refuses repo D and any other repo that uses it.

## 2. What was measured
Measured on 2026-12-27 in a throwaway copy, since removed.
- The Debian 13 images have the same Node versions as today (22.24.0, 24.24.0, 26.15.1), for x64 and arm64. Our Dockerfile built on them unchanged.
- **Node tests:** all 377 passed.
- **Native-module tests:** 25 passed and 3 failed. Those 3 expect glibc 2.36 and expect sqlite3 6.0.1 to be refused.
- sqlite3 5.1.7 and bcrypt 5.1.0 loaded and worked on all three Node versions.
- The Node 22 image is about 5 MB bigger.

## 3. Repo D: every known blocker

| # | Blocker | Cleared by Task 108? |
|---|---|---|
| 1 | Old lock-file entries | Already cleared on our copy by Task 107. D itself is unchanged |
| 2 | sqlite3 6.0.1 needs glibc 2.38 | **Yes** |
| 3 | `unrs-resolver@1.11.1` has an install script | No. An operator setting skips it, tested |
| 4 | The tests expect Postgres at 127.0.0.1:5432 with their own login | No. Needs separate database settings |
| 5 | With Postgres turned off, 29 tests fail and 91 pass, even in a plain Node 24 or 26 container without autosp | No. Cause not known |

**D would still be NOT READY because of 4 and 5.** There may be more behind them.

## 4. Design
- Change the three base images in `config/node_images.toml`, pinned by digest. Node versions stay the same.
- The three move together, so there is only one glibc to support.
- The glibc check stays: a binary that needs more than 2.41 is still refused by name.
- Update the messages, comments and docs that say 2.36.
- The dependency record and the evidence pack state the image's own glibc version (section 12).

## 5. Impact on Rudra's TypeScript work
- TypeScript builds on these same images, so its tests would run on Debian 13 too.
- There is no TypeScript pack code on `main` yet, so nothing there needs changing today. Rudra's unpushed work is unknown to me.
- Image tags change, so everyone must run `bash scripts/setup-test-images.sh node` once after pulling.
- No Node API, test runner or setting changes.

## 6. Native modules to re-test
Each on Node 22, 24 and 26, with no network, loading and really being used:
- sqlite3 6.0.1, 5.1.7 and 5.1.6
- bcrypt 5.1.1, 5.1.0 and 5.0.1 (5.0.1 is x64 only)
- better-sqlite3, which ships its own binaries

arm64 is only checked if someone has an arm64 machine. Otherwise the results say it wasn't tested.

## 7. Out of scope
- Separate database settings, pre-test commands, Redis and the Babel build step
- Python and Java images, and new Node versions
- Musl or Windows binaries, and compiling from source
- Fixing D's own failing tests
- The Job 1 fixes

## 8. Rollback
Revert the one commit that changes the images, then rebuild them. The old images are pinned by digest, so they come back the same. No database or customer change is involved. After a rollback, sqlite3 6.0.1 is refused by name again.

## 9. Commits (one push at the end)
1. This brief.
2. The three base images, plus the glibc tests and messages.
3. The native-module re-tests.
4. Decision record, docs, PROGRESS.md and D's result.

## 10. Acceptance criteria
- All three images build, report the pinned Node version and have glibc 2.41.
- Every module in section 6 loads and works.
- A binary that needs a newer glibc than the image is still refused before download.
- All existing tests pass, with none skipped or weakened.
- `check-repo` on a copy of D gets past sqlite3, and the result names the next blocker. READY is only claimed if `check-repo` says so.
- Rudra and Yug are told: the Node images are the founder's (D-100), and no TypeScript code on
  `main` depends on them yet. (The draft waited for Rudra's agreement; the founder dropped that.)

## 11. Tests
- Update the 3 tests that expect glibc 2.36. sqlite3 6.0.1 changes from "refused" to "loads and works".
- Keep a refusal test, using a made-up entry that needs a glibc newer than 2.41.
- Run the full Node, native-module, lock-file and `check-repo` tests.

## 12. Cost and risk
- **Cost:** free. Everyone downloads and rebuilds three images once.
- **Main risk:** a customer may run an older system than our image. A native module could then pass here and fail on their servers. The report should state the glibc version we tested on.
- **Smaller risk:** Debian 13 has newer system libraries, so a test that depends on them could behave differently. None did in our Node tests.

## 13. Questions for Rudra (they don't block the build)
1. Does any of your unpushed TypeScript work depend on Debian 12 or glibc 2.36?
2. Do you have native modules to add to the re-test list?
3. Is moving all three Node versions together fine, or do you need one kept on Debian 12 for a while?
4. When is a good time, so the image rebuild doesn't interrupt you?
5. Can either of you test on arm64?

## 14. As built (2026-12-27)
- **Images:** `node:22-trixie-slim`, `node:24-trixie-slim` and `node:26-trixie-slim`, pinned by
  digest, glibc 2.41, N-API 10, the same Node versions as before (22.24.0, 24.24.0, 26.15.1).
- **Load tests:** every version in config/node_binaries.toml is loaded and used on all three Node
  lines with no network (sqlite3 6.0.1, 5.1.7, 5.1.6; bcrypt 5.1.1, 5.1.0, 5.0.1), and a unit test
  fails if a listed version has no load test. The other versions' locks are in
  tests/fixtures/node_native. better-sqlite3 13.2.0 is loaded on all three too.
- **Refusal kept:** a made-up binary that needs glibc 2.42 is refused by name on each image.
- **Record:** `dependencies.prepared` has `glibc`, and the evidence pack says "Node 24 on
  linux-x64-glibc 2.41". Older records have no such field and read as before.
- **Shared code:** the images only (Rudra and Yug: run `bash scripts/setup-test-images.sh node` once
  after pulling). Python and Java behaviour is unchanged.

## 15. Repo D (check-repo on a copy with its lock refreshed; nothing changed on GitHub)

| Run | Result | Reason |
|---|---|---|
| Before (bookworm) | REFUSED | sqlite3 6.0.1 needs glibc 2.38; the image has 2.36 |
| After | REFUSED | unrs-resolver@1.11.1 has an install script |
| After, with that script skipped (a one-off setting, not committed) | **NOT READY** | 583 packages installed, sqlite3 6.0.1 from the list; 101 tests ran, 27 failures, 1 error: its tests want Postgres at 127.0.0.1:5432 |

sqlite3 is cleared. Next are its own Postgres settings, then tests that fail in a plain Node container
too (section 3, rows 4 and 5).

## 16. Not covered
- arm64: the images and binaries exist for it, but nothing was run on an arm64 machine.
- A customer whose servers have an older glibc than 2.41 (or than a binary needs): the evidence pack
  states ours, and nothing compares the two.
