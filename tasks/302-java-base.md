# Task 302: Java images, compiler, launcher, TestPlan (push 1)

Status: BUILT 2026-12-24 (tasks/300 APPROVED 2026-12-24). "As built" at the end.
Copy the pattern of: src/autosp/node/images.py, node/runners.py, docker/node-test/,
tests/test_node_base.py.

## Build
**config/java_images.toml, docker/java-test/, src/autosp/java/images.py**
- One digest-pinned Temurin JDK per major, with its full version. The image build checks the version.
- autosp's Java sources are compiled in the Dockerfile. JUnit, Vintage and ASM jars are fetched in
  that build, with the version and sha256 written in the Dockerfile; a mismatch fails the build.
- `load_java_images`, `java_image_tag` (hash of base and every file), `build_java_image`,
  `repo_java(repo)`. `scripts/setup-test-images.sh java [17 21 25]`; doctor checks the images.
- `repo_java`, first that applies: operator setting `java`; `.java-version`; in pom.xml
  `maven.compiler.release`, then the compiler plugin's `<release>`, then `java.version`, then
  `maven.compiler.source`. Take the smallest supported JDK at or above it (release 11 compiles on
  17 with `--release 11`). Above 25, or an unresolved `${...}`: refused with the value named.
  Read XML with stdlib and refuse any DOCTYPE (entity expansion).

**docker/java-test/autosp/: compile, then launch**
1. Compile `src/main/java`, then `src/test/java`, with `-g -encoding UTF-8 --release N`, into
   `/workspace/.autosp-out/`. Copy `src/main/resources` and `src/test/resources` unfiltered.
   Annotation processors (Lombok) run only if their jar is in the lock.
2. autosp's own files (`autosp_red/`, `autosp_verify/`): each file compiled alone into its own folder,
   run in a fresh class loader that holds app classes, dependencies and that one file. Parent: the
   platform loader. (Traps 1-4.) Compile them with the in-process compiler (`javax.tools`, one task
   per file, one JVM), not one `javac` process each: S5 measured 3.8-5.5 s per process (trap 11).
   The launcher must match the repo's JUnit platform version (1.x for Jupiter 5, 6.x for JUnit 6);
   S1 tested each with its own launcher only.
3. Fixed JVM flags: `-Djava.io.tmpdir=/workspace/.autosp-tmp` (trap 5), a heap cap that fits
   TEST_MEMORY, SerialGC. Take the numbers from S5.

**Output lines** (same shape as reporter-node.mjs)
- `AUTOSP-TEST {json}` per test, `AUTOSP-SKIP <reason>`, one `AUTOSP-SUMMARY {counts}`.
- `failed` only for an AssertionError or a subclass; any other throwable is `errors`; disabled and
  aborted (assumptions) are `skipped`; a failed `@BeforeAll` or container is `errors`.
- A compile failure prints the compiler's messages and counts as an error, never a pass.
- `System.out` and `System.err` are replaced: test output is prefixed and "autosp-" defused.
- No summary (the app called `System.exit`, out of memory, killed): error. Zero tests: ran = 0.
- Limit to record: tests share the JVM with the reporter, so hostile test code could still forge a
  line through the raw file descriptor. Compare with pytest's exposure and state it in D-301.

**src/autosp/testplan.py (shared: founder, Rudra)**
- Fields `java`, property `on_java`; branches in `env`, `mounts`, `_check_java`, `version`, `image`,
  `label`, `command`, `parse`, `resolve`, `plan_for`, `require_image`. Settings `java`, `test_runner =
  "junit"`; CLI `--java`; `tenant_policy.TEST_KEYS`.
- Refuse in test_env: JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS, _JAVA_OPTIONS, CLASSPATH, JAVA_HOME,
  MAVEN_*, GRADLE_*.
- If a third set of branches makes TestPlan hard to read, propose a small per-language object to the
  founder. Don't refactor it on your own.

**src/autosp/sandbox/docker_runner.py (shared)**: the shell copy wrapper for `autosp-java:` (trap 6).

**src/autosp/policy.py (shared)** (trap 7)
- PROTECTED_GLOBS: `src/test/*`, `*/src/test/*`, `src/it/*`, `src/integrationtest/*`, `pom.xml`,
  `*/pom.xml`, `*.gradle`, `*.gradle.kts`, `gradle.properties`, `gradle/*`, `mvnw*`, `gradlew*`, `.mvn/*`,
  `.java-version`, `.sdkmanrc`, `lombok.config`. Matching is on lower-cased paths, so don't use
  `*test.java`: it also matches `Contest.java`.
- DEPENDENCY_NAMES: `autosp-java.lock`, `gradle.lockfile`, `libs.versions.toml`,
  `verification-metadata.xml`.
- SUPPRESSION_MARKERS: `NOSONAR`, `SuppressFBWarnings`. Not `@SuppressWarnings`: ordinary code uses it.

**src/autosp/lang/java.py**: `JavaPack`, registered in `get_pack`. File rule and prompt text final;
tracer a stub that always answers "unknown" until task 304, as JavaScript's was.
- `test_name`: `^[A-Z][A-Za-z0-9]{0,39}Test\.java$`. `test_file("mut_000")` gives `Mut000Test.java`.

**testapps/java_plain_app**: no dependencies, a few JUnit tests, a README.

## Tests (tests/test_java_base.py)
- Images: digest required, tag changes with any file, each version source, each refusal.
- Parser: failure vs error vs skipped, compile error, missing summary, zero tests, forged lines on
  stdout and stderr, non-ASCII output.
- Docker, on 17, 21, 25: java_plain_app passes; two files with the same class both run; a
  package-private class under another file name runs; package-private access works; `System.exit` in
  a test is an error.
- Policy: every path in trap 7 is protected; `src/main/java/.../Contest.java` is not.
- Python's and JavaScript's plans: sandbox argv, image tags and prompts identical to before.

## Done when
- [x] The tests above pass and `run` still refuses Java before any model call.
- [ ] Real `bash scripts/verify.sh` output pasted; "As built" added here; PROGRESS.md updated.

## As built (2026-12-24, branch java-302)
Everything below is tested in tests/test_java_base.py (101 tests; the Docker ones on 17, 21 and 25).
- **Images:** `config/java_images.toml` (Temurin 17.0.21.1, 21.0.13.1, 25.0.5.1, digest-pinned);
  `docker/java-test/Dockerfile` fetches 15 jars from Maven Central with `ADD --checksum=sha256`
  (JUnit 6.1.3 platform, Jupiter and Vintage; junit 4.13.2; hamcrest-core 1.3; opentest4j 1.3.0;
  apiguardian 1.1.2; jspecify 1.0.0; ASM 9.11.1 for Task 304, unused yet). Each sha256 was computed
  from a file whose sha1 matched Central's published `.sha1`. Licences read from each pom: EPL-2.0,
  EPL-1.0, BSD-3-Clause, Apache-2.0; ASM BSD-3-Clause (the founder's question 5). The launcher is
  compiled in the build with `--release 17 -Xlint:all -Werror`. `src/autosp/java/images.py`:
  `load_java_images`, `java_image_tag` (base + every file, CRLF-normalised), `build_java_image`
  (checks the JVM's `java.version`), `repo_java`. `scripts/setup-test-images.sh java [17 21 25]`
  (and with no arguments); doctor's "java test images" (SKIP when missing, as Node's).
- **Version:** operator `java`, then `.java-version`, then pom.xml (`maven.compiler.release`, the
  compiler plugin's `<release>`, `java.version`, `maven.compiler.source`; `${x}` resolved from the
  pom's own properties, 1.8 read as 8), then 21. The smallest supported JDK at or above it runs.
  Refused, each named: above 25, an unresolved or parent property, a non-number, a DOCTYPE or
  ENTITY, a pom over 1 MiB, unparsable XML, a top element other than `<project>`.
- **Launcher** (`docker/java-test/autosp/src/autosp/java/launcher/`: Main, Javac, Report, Guard):
  `--release N suite` compiles `src/main/java` then `src/test/java` with `javax.tools` in its own
  JVM (`-g -encoding UTF-8 --release N -proc:none`, explicit class path) into `.autosp-out/`, and
  runs the classes matching Surefire's default includes (`Test*`, `*Test`, `*Tests`, `*TestCase`;
  no `$` classes), so the suite is the one `mvn test` runs. Resources are put on the loader's path
  as folders, not copied. `--release N own DIR` compiles each file under DIR alone into
  `.autosp-out/own/NNN/` and runs it in a fresh loader with the app's classes. Output lines as
  planned; javac's errors are printed defused as `! javac: ...` and counted as one error per file.
  The JVM halts after the summary without running the app's shutdown hooks.
- **Command** (`src/autosp/java/runners.py`): `sh -c 'mkdir -p /workspace/.autosp-tmp && exec "$@"'`
  then `java -XX:+UseSerialGC -Xmx320m -Xss1m -XX:MaxMetaspaceSize=192m -XX:TieredStopAtLevel=1
  -XX:-UsePerfData -Dfile.encoding=UTF-8 -Djava.io.tmpdir=/workspace/.autosp-tmp`. `parse` is
  stricter than Node's: more or fewer than one summary line is an error.
- **TestPlan** (shared): field `java`, `on_java`, `JAVA_LANGUAGES`, `DEFAULT_JAVA = "21"`, runner
  `junit`; branches in `env`, `__post_init__` (`_check_java`), `version`, `image`, `label`,
  `command`, `parse`, `resolve`, `plan_for`, `require_image`. `TEST_KEYS` gains `java`; CLI
  `--java`; check-repo says where the version came from. TestPlan is still readable with three
  sets of branches, so no per-language object was proposed.
- **Sandbox** (shared): `autosp-java:` images use the sh copy wrapper (trap 6).
- **Policy** (shared, every language): trap 7's globs, plus `*/src/it/*` and
  `*/src/integrationtest/*` for modules; the four lock names; `NOSONAR` and `SuppressFBWarnings`.
- **JavaPack** (`lang/java.py`): file rule `^[A-Z][A-Za-z0-9]{0,39}Test\.java$`, `test_file` in
  CamelCase (`mut_000` gives `Mut000Test.java`), the final prompt note, the PAYLOAD line rules
  (built here, not in 304: one line, JSON-style literal, else None). Tracer stub: always "unknown".
- **testapps/java_plain_app**: Greeter with a resource, a package-private method and class; 5 tests.

Differences from the brief:
- The test loaders' parent is the loader holding the launcher and JUnit, not the platform loader:
  the engine and the tests must share JUnit's annotation classes. So code under test can see
  autosp's launcher classes (`autosp.java.launcher.*`, nothing secret).
- javac uses `--release` = the JDK major, not the repo's level (release 11 code compiles as 17).
- `test_args` and `dependencies` are refused for Java (dependencies come with Task 303).
- Before Task 303, the repo's tests compile against autosp's JUnit 6.1.3, whatever the pom names.

D-301's limit compared with pytest's: both run tests in the process that reports them, so code
under test can forge a result line in both. The Java launcher prefixes and defuses System.out and
System.err and rejects a run with any summary count but one; writes to the raw file descriptor
are not caught. Same exposure as pytest, slightly narrower than Node's jest/vitest/mocha.

Not covered: Gradle layout, multi-module builds, annotation processors, generated sources, a
JUnit 5 platform launcher (the image has 6.1.3 only), repos whose tests need dependencies.

Checks: Python's and JavaScript's images, labels, env, sandbox argv, RED prompts and write_test
schemas were compared with origin/main's in a separate worktree: identical. The only other
difference was the order of a Python set in COPY_WRAPPER, which already varies with
PYTHONHASHSEED on main.
