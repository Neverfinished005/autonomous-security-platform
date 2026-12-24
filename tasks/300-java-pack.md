# Task 300: the Java pack (brief)

Status: APPROVED 2026-12-24 with the founder's answers (below). Owner: Yug (D-100). Decisions
D-300 to D-305 are recorded in docs/decisions.md. Written against main at 13fe6f0 (Task 100 push 5);
Task 301's spike ran first (tasks/301 "Findings").

## Founder's answers (2026-12-24): each question's recommendation, accepted as written
1. Build Java now, ahead of a Java partner: yes. The 27-30 day estimate stays UNVERIFIED.
2. D-301: repos that need build plugins or generated sources to compile are refused in v1, and
   check-repo says so. Maven, Gradle and their wrappers never run on a customer repo.
3. D-302: a hash-pinned `autosp-java.lock` that the operator generates and keeps. The lock command
   uses Maven's model-builder and resolver libraries (not Maven, no plugins, no build extensions) in
   D-052's networked relock sandbox, with a workspace holding only the pom. Their licences are
   checked in Task 303 before they enter an image.
4. D-300: Java 17, 21 and 25, default 21. Java 8 and 11 stay out.
5. ASM inside the agent jar, renamed into autosp's package. Its licence is checked in Task 302.
Build tasks 302-306 in order, one push each. Python's and JavaScript's behaviour must not change.

Read with: D-100, D-047 (images, runners), D-048 (dependencies), D-050 (E2), D-042 and D-045 (SQLi
Gate 2), D-051 and D-105 (services), D-054 (re-scan), Task 062 (audit), Task 064 (language packs),
Task 100 (the pattern to copy). docs/stack-estimate.md put Java at about 27-30 developer days
(UNVERIFIED, and made before language packs existed) and advised Java once a paying partner is in
sight. Starting now is the founder's and Yug's call; question 1.

## Goal
A Java repo with a SQL injection finding goes through the same pipeline as Python and JavaScript:
RED reproduces it with a failing test, BLUE patches it, three gates verify, a human merges.

## Scope
**In (v1):** Java 17, 21, 25; single-module Maven-layout repos (`src/main/java`, `src/test/java`);
JUnit 5 and 6, and JUnit 4 through the Vintage engine if the spike shows it works; JDBC, including
code that reaches JDBC through Spring's JdbcTemplate; CWE-89 only; PostgreSQL, MySQL and H2.

**Out (later briefs):** XSS and command injection (`xss_test` and `cmdi_test` return None, so a human
decides); multi-module builds; Gradle repos without a dependency lock we can read; Kotlin, Scala,
Android; tests needing Docker (Testcontainers); dependency upgrades; the regression-test PR
(retention.py already answers "not offered for java yet"); `--scan` (findings come from SARIF).

**How a repo becomes Java:** the operator sets `language = "java"`. Never detected from repo files.

## Decisions proposed
- **D-300 Images.** Eclipse Temurin JDK 17, 21, 25, pinned by digest in config/java_images.toml, plus
  autosp's files in `/opt/autosp/java/`. Tag `autosp-java:<major>-<hash>`, run with `--pull never`.
  Default 21. A repo asking for anything else is refused, naming the value and the list.
- **D-301 autosp compiles and runs the tests itself.** `javac` and autosp's own launcher (JUnit
  Platform Launcher API), both in the image. Maven, Gradle, `mvnw`, `gradlew` and their plugins are
  never run on a customer repo, as package.json scripts never are (D-101). Cost: repos that need
  generated sources (OpenAPI, protobuf, jOOQ) or a plugin to compile are refused; check-repo says so.
- **D-302 Dependencies from a hash-pinned lock.** `autosp-java.lock`: one line per jar, exact
  coordinates and sha256. No lock, or a line without sha256: refused (D-048's rule for unhashed
  pins). Then D-048's three steps: fetch (URL list only), unpack, test offline. How the lock is made
  is a separate operator command: Task 303.
- **D-303 E2 by autosp's Java agent**, which records whether the finding's line started to run. Not
  JaCoCo: it marks a line as covered only when a later probe runs, so a line that throws looks
  uncovered, and a SQL injection payload often makes exactly that line throw.
- **D-304 Gate 2 rule `sqli-queryshape-java-v1`.** Python v2's invariant (D-042), with SQL captured by
  the same agent at the JDBC driver's `Connection` and `Statement` calls.
- **D-305 Gate 3** through the pinned Semgrep, as for JavaScript: a taint rule and an audit inventory.
  No Java parser is added to Python.

## Traps found in the code (checked 2026-12-23, each one has a task)
| # | Fact | Consequence | Task |
|---|---|---|---|
| 1 | trigate.py writes RED's source under other names (`test_file("red")`, `test_file("mut_000")`...) | A `public` class then fails to compile. RED's class must be package-private | 304 |
| 2 | Every Gate 2 variant contains the same class | One `javac` call for all: "duplicate class". Compile each file to its own folder | 302 |
| 3 | App and test in different class loaders: `IllegalAccessError` on package-private members | One fresh loader per test file, holding app classes and test together | 302 |
| 4 | RED's and the verifier's folders (`autosp_red`, `autosp_verify`) are mounted read-only | Compiled classes go elsewhere, never beside the source | 302 |
| 5 | `/tmp` is mounted noexec; `/workspace` is exec | Native libraries unpacked to java.io.tmpdir fail there. Point it into /workspace | 302 |
| 6 | docker_runner uses the Python copy wrapper unless the image is `autosp-node:` | The Java image has no Python: it needs the shell wrapper too | 302 |
| 7 | policy.py does not protect `src/test/java/**`, `pom.xml`, `build.gradle` or `mvnw` | Today BLUE could edit a Java repo's tests. Fix before BLUE ever runs on Java | 302 |
| 8 | Services hand over `postgresql://user:pw@db/...` | JDBC needs `jdbc:postgresql://...`. A Java plan needs its own URL form | 305 |
| 9 | The JVM echoes JAVA_TOOL_OPTIONS on stderr at start | The nonce appears in the output. Match the full result line, never the nonce alone | 304 |

| 10 | ASM reports a line number before that label's stack map frame (Task 301 S3) | A probe emitted at the line-number event gives VerifyError. Emit it before the line's first instruction | 304 |
| 11 | A separate `javac` takes 3.8-5.5 s per file in the sandbox (S5) | 40 variants would take 150-220 s. Compile them with the in-process compiler | 302 |
| 12 | The Maven resolver without the session's system properties drops a jar with no error (S6) | A lock silently missing a jar. Set them, and test against a recorded `mvn dependency:list` | 303 |
| 13 | javac gives the operand lines of a multi-line `+` concatenation no line-table entry (S3) | A finding on such a line gives E2 "unknown", never a pass | 304 |

Facts 1, 2, 3 and 9 were reproduced on JDK 21; the rest were read in the source. Facts 10-13 come
from Task 301 (2026-12-23, on 17, 21 and 25). All six spike experiments passed; none breaks the
plan. Results and the changes they make: tasks/301 "Findings".

## Order
| Task | What | Lands on main |
|---|---|---|
| 301 | Spike: prove the risky parts, throwaway code | findings only |
| 302 | Images, compile, launcher, TestPlan, protected paths | push 1 |
| 303 | Dependencies, lock command, check-repo | push 2 |
| 304 | RED and E2 | push 3 |
| 305 | SQLi Gate 2, services | push 4 |
| 306 | Gate 3, whole pipeline | push 5 |

One push per task through `bash scripts/push.sh`. Between pushes Java stays refused before any model
call, because `checks_for("java")` raises until task 305 registers it (pipeline.py does this already).

## Shared code
JavaScript (founder) and TypeScript (Rudra) use the same files. For each shared change: fetch first,
keep it small, name the affected owners in the commit message, and show that Python's and
JavaScript's behaviour is unchanged (every existing test passes, golden outputs identical).

## Acceptance (whole task)
- [ ] Every existing test passes; Python's and JavaScript's rules hashes and image tags unchanged.
- [ ] Each correct fix in Task 305's table is VERIFIED_FIXED and each known-bad fix is rejected.
- [ ] Every refusal in tasks 302 and 303 has a test that checks its message.
- [ ] No paid model call: tests use scripted responses. No success rate is claimed on real repos.
- [ ] Real `bash scripts/verify.sh` output pasted for each push.

## Questions for the founder
1. Build Java now, ahead of a Java partner? The estimate advised waiting.
2. D-301: accept that repos needing build plugins are refused in v1? (Recommended: yes. The
   alternative runs customer build code and needs every plugin in the dependency lock.)
3. D-302: a lock the operator generates and commits or stores? (Recommended: yes. The alternative,
   trusting whatever Maven Central returns first, is what D-048 declined for Python.)
4. D-300: versions 17, 21, 25 with default 21? Java 8 and 11 stay out, which rules out older
   enterprise repos.
5. ASM (bytecode library) inside the agent jar: a new third-party component in the sandbox image, not
   in autosp's Python dependencies. Needed because Java 17 and 21 have no public class-file API.
   Accept?
