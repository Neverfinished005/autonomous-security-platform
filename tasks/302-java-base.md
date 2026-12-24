# Task 302: Java images, compiler, launcher, TestPlan (push 1)

Status: READY (tasks/300 APPROVED 2026-12-24; tasks/301 S1, S2, S5 passed).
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
- [ ] The tests above pass and `run` still refuses Java before any model call.
- [ ] Real `bash scripts/verify.sh` output pasted; "As built" added here; PROGRESS.md updated.
