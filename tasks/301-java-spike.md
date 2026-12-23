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
(not run yet)

## Done when
- [ ] S1-S6 answered on 17, 21 and 25 with real output.
- [ ] tasks/300 and the affected task files updated where a result changed the plan.
- [ ] Founder has the findings with the questions in tasks/300.
