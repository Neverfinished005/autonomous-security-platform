# Task 301: Java spike (throwaway code, findings only)

Status: READY. Needs no founder approval: nothing it writes ships. Read tasks/300 first.
Work in a folder outside the repo (e.g. `../autosp-java-spike`). Only this file changes in the repo.

## Why
Tasks 302-305 rest on six assumptions. Each is cheap to test now and expensive to discover in push 4.

## Set-up
Docker, and a Temurin JDK image for 17, 21 and 25. Run every experiment on all three, inside a
container with the sandbox's real limits, or the numbers mean nothing:
`--user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --read-only --network none
--memory 768m --memory-swap 768m --cpus 1 --pids-limit 128 --tmpfs /tmp:rw,noexec,nosuid,size=64m`
plus an exec tmpfs of 256 MiB at `/workspace` (see build_run_args in docker_runner.py for the exact
form, and TEST_MEMORY in testplan.py for the memory).

## Experiments
| # | Question | Pass | If it fails |
|---|---|---|---|
| S1 | Can `javac` plus the JUnit Platform Launcher run a small suite with no Maven? | Results match `mvn test` on the same repo | D-301 falls; discuss running Maven offline |
| S2 | JUnit 4 through the Vintage engine under the same launcher? | JUnit 4 tests run and report assertion failures as failures | JUnit 4 repos are refused by name in v1 |
| S3 | Does an ASM agent see the finding's line run when that line throws, and not when the method returns before it? | "yes" and "no" | No E2 for Java; say so in the record |
| S4 | Does the agent capture SQL text at the driver for pgjdbc, Connector/J and H2, directly, through HikariCP and through JdbcTemplate? | One record per statement, template text before values | Narrow the driver list, or wrap `Driver.connect` |
| S5 | Can one JVM run 40 variants, one fresh class loader each, inside 120 s? | Yes, with time and peak memory noted | One JVM per variant, or a higher timeout |
| S6 | Can a dependency list be computed from a pom.xml with a parent (spring-boot-starter-parent) and an imported BOM, without loading build extensions or running plugins? | Same jars as `mvn dependency:list` | Customer runs a command we give and sends the list |

S3 detail: test a one-line statement, a statement over three lines with the finding on its second
line, a lambda, a constructor and a static initialiser. A line with no entry in the class file's line
table must give "unknown", never "no".

S4 detail: pools and drivers call each other, so one query can be seen twice. Record the
outermost call only, with a per-thread depth counter.

S6 detail: use Maven's own model-building and resolver libraries in a small program. Running
`mvn` with a customer pom can load `<build><extensions>`, which is code, with network access.

## Report
Fill in below: result per experiment and per JDK, the command used, real output (short), and the change
each failure makes to tasks 302-305. No result is written from memory or expectation.

### Findings
Run 2026-12-23 by Yug's Claude session, throwaway code in `D:/autosp-java-spike` (not committed).
Every experiment ran on all three JDKs with the sandbox flags above (memory 768m, network none,
`/workspace` exec tmpfs 256 MiB, user 65532), through one wrapper script. Exceptions, each stated
below: S4's database runs used an internal Docker network, and S6 needs network by design (it is
the operator's lock command, Task 303). `mvn` was run only for comparison, never in the sandbox.

**Versions used** (looked up on Maven Central, then downloaded by Maven into the spike folder):
eclipse-temurin `17-jdk` sha256:1d0ac6d98a063ae0e3971141faa815077dbf7a76aff7759fd1123d7256307ca9
(17.0.21.1), `21-jdk` sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d
(21.0.13.1), `25-jdk` sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677
(25.0.5.1); comparison `maven:3.9-eclipse-temurin-21` (Maven 3.9.16). JUnit 6.1.3 and 5.14.5
(platform 1.14.5), junit 4.13.2, ASM 9.11.1, pgjdbc 42.7.15, mysql-connector-j 26.10.0,
H2 2.6.260, HikariCP 7.1.0, spring-jdbc 7.1.1, maven-resolver-provider 3.9.16 with
maven-resolver-supplier 1.9.27. Databases: the repo's pinned postgres 16.4 and mysql 8.4
(config/service_images.toml). These are the spike's versions, not pins for task 302.

| # | 17 | 21 | 25 | Result |
|---|---|---|---|---|
| S1 | pass | pass | pass | Same tests, same outcome per test as `mvn test` |
| S2 | pass | pass | pass | JUnit 4 failures are FAILED with `java.lang.AssertionError`; same as `mvn test` |
| S3 | pass | pass | pass | after one fix to the probe's position (VerifyError first) |
| S4 | pass | pass | pass | 4 statements give exactly 4 records, everywhere |
| S5 | pass | pass | pass | 40 variants: compile 19-26 s, run 15-20 s, peak 90-201 MiB |
| S6 | pass | pass | pass | 63 of 63 jars identical to `mvn dependency:list`, after one fix |

**S1: javac + JUnit Platform Launcher, no Maven.** A Jupiter suite (pass, assertion failure,
exception, `@Disabled`, failed assumption, `@ParameterizedTest`, `@Nested`, package-private class and
method). Compiled with `javac` (main, then tests), run by a 100-line launcher (`LauncherFactory`,
`selectClass` per class loaded from a fresh `URLClassLoader` with app + test classes; trap 3 holds:
package-private access works). Output, JDK 21 (17 and 25 identical apart from timings):
```
AUTOSP-RESULT test FAILED .../[method:errors()] java.lang.ArithmeticException: / by zero
AUTOSP-RESULT test ABORTED .../[method:aborted()] org.opentest4j.TestAbortedException: Assumption failed: assumption
AUTOSP-RESULT test FAILED .../[method:failsAssertion()] org.opentest4j.AssertionFailedError: expected: <4> but was: <3>
AUTOSP-RESULT test SKIPPED .../[method:disabled()]
AUTOSP-RESULT test FAILED .../[test-template-invocation:#3] org.opentest4j.AssertionFailedError: expected: <true> but was: <false>
(+ 6 SUCCESSFUL, including packagePrivateAccess() and nested-class:Inner)
AUTOSP-SUMMARY dirs=1 seconds=2.02 heap_peak_mib=7 cgroup_peak_mib=73
```
`mvn test`: `Tests run: 11, Failures: 2, Errors: 1, Skipped: 2`: the same three failing tests, and
Maven counts the aborted test as skipped. The same suite on JUnit 5.14.5 (its own platform 1.14.5
launcher, same launcher source unchanged) gave the same 11 results. **Not tested:** a JUnit 6
launcher running a Jupiter 5 engine; each pairing used its own matching launcher.

**S2: JUnit 4 through Vintage 6.1.3.** Pass, `assertEquals` failure, exception, `@Ignore`,
`Assume`, `@Test(expected=...)`, `@RunWith(Parameterized.class)`: 10 tests, results as expected on
all three JDKs, e.g. `FAILED ... failsAssertion(com.example.CalcTest) java.lang.AssertionError:
expected:<4> but was:<3>`, `ABORTED ... org.junit.AssumptionViolatedException`. `mvn test`:
`Tests run: 10, Failures: 2, Errors: 1, Skipped: 2`, same tests. JUnit 6 prints an INFO notice on
every run: "The JUnit Vintage engine is deprecated".

**S3: the ASM agent sees a line start.** Probe = a static call inserted at the first instruction of
each line-table entry for the line. First run on all JDKs: every test of the class failed with
`java.lang.VerifyError: Expecting a stackmap frame at branch target 9`. Cause: ASM reports label,
line number, then that label's stack map frame; a probe emitted at the line-number event lands before
the frame. Fixed by emitting it just before the line's first real instruction (after the frame).
Then, identical on 17, 21 and 25:
```
AUTOSP-E2 com/example/Target:8  yes                           static initialiser
AUTOSP-E2 com/example/Target:14 yes                           constructor, line throws
AUTOSP-E2 com/example/Target:18 yes                           one-line statement, throws
AUTOSP-E2 com/example/Target:23 no                            method returned before the line
AUTOSP-E2 com/example/Target:28 yes                           2nd line of a 3-line call, throws there
AUTOSP-E2 com/example/Target:35 unknown(no line-table entry)  2nd line of a 3-line "+" concatenation
AUTOSP-E2 com/example/Target:42 yes                           lambda body, throws
AUTOSP-E2 com/example/Target:46 unknown(no line-table entry)  comment line
AUTOSP-E2 com/example/NeverLoaded:3 unknown(class not loaded)
```
javap's line table shows why line 35 is unknown: `multiLineConcat` has entries for 34 and 37 only;
`multiLine` has one for 28 (the argument line holds a call). So javac gives the operand lines of a
`+` concatenation no entry, and a scanner finding that points at the tainted operand of a
concatenated SQL string comes out "unknown", never E2, under the brief's rule. ASM 9.11.1 read
Java 25 class files (version 69) without trouble.

**S4: SQL text at the driver.** Agent instruments any non-interface class that implements
`java.sql.Connection` (`prepareStatement`, `prepareCall`, `nativeSQL`) or `java.sql.Statement`
(`execute`, `executeQuery`, `executeUpdate`, `executeLargeUpdate`, `addBatch`), String first argument,
supertypes read as class-file resources (no class loading in the transformer). Four statements per
scenario (CREATE by `execute`, INSERT by `prepareStatement` + `setString`, SELECT by `executeQuery`,
DELETE by `addBatch`): direct on the driver, through HikariCP, JdbcTemplate on HikariCP, JdbcTemplate
on `SimpleDriverDataSource`. Every JDK x database x scenario gave exactly 4 records, e.g. Postgres:
```
org.postgresql.jdbc.PgConnection#prepareStatement INSERT INTO t_direct (n) VALUES (?)
com.zaxxer.hikari.pool.HikariProxyConnection#prepareStatement INSERT INTO t_hikari (n) VALUES (?)
com.zaxxer.hikari.pool.HikariProxyStatement#executeQuery SELECT n FROM t_jt WHERE n = 'a''b'
```
Template text (`?`), never the bound value. Outermost-only matters: with the filter off, JDK 21
gave H2 `direct=4 hikari=11 jdbctemplate-on-hikari=11`, Postgres and MySQL `direct=6 hikari=13`
(HikariProxy -> ProxyStatement -> driver; Connector/J's `prepareStatement` calls itself and
`nativeSQL`). The filter used a stack check (skip if an instrumented JDBC method is already on the
thread's stack) instead of a depth counter: same effect, and it needs no try/finally, which would
mean recomputing stack map frames (the S3 trap). No driver-internal or pool-internal query (Hikari's
validation, Connector/J's session set-up) was recorded. MySQL 8.4 with Connector/J 26.10.0 and no
TLS connected with `allowPublicKeyRetrieval=true&useSSL=false` in the URL.

**S5: 40 variants in one JVM.** 40 copies of one test class `com.example.VariantTest` (trap 2: the
same name each time), each in its own folder, 3 tests each (2 using H2 through the app's JDBC code),
agent on (SQL capture + one line probe). One launcher JVM, one fresh `URLClassLoader` per variant:
| JDK | compile 40 (in-process) | one separate `javac` | run 40 | cgroup peak | results |
|---|---|---|---|---|---|
| 17 | 26.1 s | 5.5 s | 18.2 s | 95 MiB | 72 pass, 48 fail (48 expected), E2 yes, 240 SQL records (240 expected) |
| 21 | 19.5 s | 4.5 s | 21.2 s | 90 MiB | same |
| 25 | 21.4 s | 3.8 s | 16.5 s | 201 MiB | same |

In-process = `javax.tools.JavaCompiler`, one task per variant, in one JVM. A separate `javac` per
variant would cost 40 x 3.8-5.5 s = 150-220 s, over 120 s. Without the agent the run took 7.2 s
(JDK 21) instead of 19.7 s; the likely cost is the supertype lookup the transformer does for every
loaded class (not profiled).

**S6: dependency list from a pom without Maven plugins.** Pom: parent spring-boot-starter-parent
4.2.1, an imported BOM (junit-bom 6.1.3, which Boot also manages), a property override
(`postgresql.version`), an exclusion (HikariCP), runtime and test dependencies. A 120-line program
on Maven's model builder (`setProcessPlugins(false)`) and resolver (`RepositorySystemSupplier`,
`MavenRepositorySystemUtils.newSession()`), parent and BOM POMs from Maven Central only
(repositories in poms ignored). First result: 62 jars, `hamcrest-core:3.0:test` missing, with no
error. Setting the project as root artifact did not change it; giving the session the system
properties (`session.setSystemProperties`) did. Then on all three JDKs:
`63 deps (mvn 63), diff lines: 0`, with each jar's sha256, e.g.
`org.postgresql:postgresql:jar:42.7.15:runtime sha256=9776fca6...a95ef8881`. With a nonexistent
`<build><extensions>` entry added, the program printed `build extensions declared (not loaded): 1`
and the same 63 jars, while `mvn dependency:list` on the same pom went straight to
`Downloading from central: .../evil-extension-1.0.jar`: Maven fetches build extensions to answer
even this question, which is D-301's reason for never running it.

### What changes in tasks 302-305
- **302:** compile autosp's per-file variants with the in-process compiler (one task per file, own
  output folder), not one `javac` process each (S5). The JUnit platform launcher must match the
  repo's platform version (1.x for Jupiter 5, 6.x for JUnit 6); a mixed pairing is untested.
  Peak memory in S5 stayed under 210 MiB of 768; heap cap still to be set from a bigger suite.
- **303:** the lock command must set the session's system properties and the project as root
  artifact, as Maven does; without the first, a jar goes missing silently. Its test compares a
  known pom's list with a recorded `mvn dependency:list`. The program needs Maven's model-builder and
  resolver libraries (27 jars in the spike; licences not yet checked) in the lock command's image: a new
  component, in the founder's question 3. The lock needs `junit-platform-launcher` at the repo's
  platform version even when the pom doesn't declare it (surefire adds it itself).
- **304:** insert the probe after the label's stack map frame. Findings on an operand line of a `+`
  concatenation have no line-table entry and give "unknown" (kept, as the brief says; a later
  brief may map them to the statement's first line). Pre-filter classes before reading supertypes.
- **305:** outermost-call filter by stack check against the set of instrumented methods (or a depth
  counter with try/finally and recomputed frames); without a filter, records double or triple.
  MySQL 8.4 without TLS needs `allowPublicKeyRetrieval=true&useSSL=false` (worked in S4).

## Done when
- [x] S1-S6 answered on 17, 21 and 25 with real output.
- [x] tasks/300 and the affected task files updated where a result changed the plan.
- [ ] Founder has the findings with the questions in tasks/300.
