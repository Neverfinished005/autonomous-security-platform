# Task 303: Java dependencies and check-repo (push 2)

Status: BUILT 2026-12-26 (Task 302 built, S6 passed). "As built" at the end.
Copy the pattern of: src/autosp/node/npm.py, node/extract.py, tests/test_node_npm.py. This path is
security-critical: D-048 is the rule.

## The lock: `autosp-java.lock`
Neither pom.xml nor Maven gives us hashes, so autosp defines its own small file. First line
`# autosp-java-lock v1`, then one jar per line, sorted:
```
org.postgresql:postgresql:42.7.4:jar sha256=<64 hex> scope=runtime
```
(the version above only shows the format). Optional classifier: `group:artifact:version:jar:classifier`.
Scopes: compile, runtime, test, provided, processor.

**Reading it** (`read_lock`), every problem named at once, before any fetch:
- Coordinates match strict patterns; no `..`, slash, `$`, whitespace, version range, `SNAPSHOT`,
  `LATEST` or `RELEASE`.
- autosp renders the URL itself, `https://repo1.maven.org/maven2/<group path>/<artifact>/<version>/...`.
  A URL in the file is refused.
- sha256 required on every line. Two versions of one artifact: refused.
- pom.xml `<dependencies>` with a direct dependency missing from the lock: refused as stale.
- Limits: 2000 jars, 1 GiB, 10 minutes.

**Making it**: `python -m autosp java-lock --repo <path>`, run by the operator, never during a job.
- Computes the runtime and test dependency list from pom.xml as S6 decided, in the networked sandbox,
  without running Maven plugins or extensions.
- docker_runner allows internet in `run_fetch` and `run_relock` only. Reuse `run_relock` (D-052) with a
  workspace holding just the pom.xml, and say so in D-302: the founder approves this wider use.
- S6's program (Maven's model builder and resolver as libraries, plugins not processed) matched
  `mvn dependency:list` only once the session had the system properties and the project as root
  artifact; without the first, a jar went missing silently (trap 12). Test against a recorded list.
  Add `junit-platform-launcher` at the repo's platform version even if the pom doesn't name it.
- Downloads each jar, checks it against the checksum Maven Central publishes, computes sha256, writes
  the lock, prints what it wrote. A person reviews and keeps it.
- Central requires publishers to supply md5 and sha1 only; sha256 is optional. So this first download
  is trusted at that moment, by a person, on purpose. The evidence pack must say
  "hashes recorded by autosp on <date>", never "verified against the publisher's sha256".
- Repositories other than Maven Central in the pom: refused, named.
- `<systemPath>` dependencies: refused.

**Gradle**: a `gradle.lockfile` lists coordinates. Turning one into `autosp-java.lock` needs no
Gradle run. Check its format in Gradle's docs first; if it takes more than a day, move it to a later
task and refuse Gradle repos by name.

## Fetch, unpack, test
- Fetch sees the URL list only, never the repo. Every file re-hashed on the host.
- "Unpack" copies jars as they are into the deps directory, mounted read-only at `/deps` (DEPS_TARGET,
  already allowed). Jars are never extracted.
- `deps.prepared` hands Java plans to `autosp.java.maven.prepared` (shared code, one branch).
- Cache: `deps.WheelCache` with the `.jar` suffix, re-hashed on every read.

## check-repo
Same steps, exit codes and no model calls. Add Java causes (output is untrusted: matched, never
followed): package does not exist / cannot find symbol (missing jar, or generated source), wrong class
file version, no tests found, connection refused on 5432 or 3306 (needs a service), Docker not found
(Testcontainers), UnsatisfiedLinkError. Refuse early with the reason: `<modules>` in the pom, no
`src/main/java`, known source generators in `<build>`.

## Tests (tests/test_java_deps.py)
- Every refusal above, with its message. A jar whose bytes changed. A stale lock.
- Docker: the fetch container cannot see the repo; the test container has no network; an app with
  H2 and JdbcTemplate is READY on 17, 21 and 25.
- DOCTYPE in pom.xml refused.

## Done when
- [x] The tests pass, `testapps/java_sqli_app` (H2, locked) is READY. verify.sh runs on the
  commit that carries this file, before the push.
- [x] "As built" added here; PROGRESS.md updated.

## As built (2026-12-26, branch java-303)
Tested in tests/test_java_deps.py (86 tests; the Docker ones on 17, 21 and 25) and
tests/test_java_base.py: 187 passed together, none skipped, with the three images built.
- **Lock** (`src/autosp/java/lock.py`): format as above. `read_lock` names every problem at once:
  bad coordinates, a version range, SNAPSHOT, LATEST or RELEASE, a URL, a missing or malformed
  sha256, an unknown scope, a duplicate, two versions of one artifact, unsorted lines, more than
  2000 jars, and a direct pom dependency missing from the lock (stale). pom dependencies with
  system scope, a `<systemPath>` or an unresolvable `${property}` are refused; import and pom types
  are skipped. A repo with Gradle files or a `gradle.lockfile` and no pom.xml is refused by name:
  "Gradle repos are out of v1 (tasks/300, Scope)". Reading `gradle.lockfile` is left for a later
  task.
- **Making it** (`src/autosp/java/lockgen.py`, `docker/java-test/autosp/lockgen/.../LockGen.java`):
  `uv run python -m autosp java-lock --repo <path> [--out FILE]`. The host first refuses
  `<modules>` and repositories other than Central (`repo1.maven.org`, `repo.maven.apache.org`).
  LockGen then runs under `run_relock` (D-302) with a workspace holding a copy of pom.xml only,
  the local repository in `/tmp`, memory 1g, tmpfs 512m, 600 s. It builds the model with the
  system properties and the project as root artifact (trap 12), refuses build extensions, and
  collects the graph without resolving jars. junit-platform-launcher is added at the engine's
  version (scope test); `test-jar` becomes the `tests` classifier; non-jar types and system scope
  are refused. On the host each jar and its `.sha1` are fetched, the sha1 checked, the sha256
  computed and the lock written with the comment "hashes recorded by autosp on <date> ... not the
  publisher's sha256. Review before keeping."
- **Maven libraries in the image**: model-builder 3.9.16 and resolver 1.9.27 with their 27 jars,
  each `ADD --checksum=sha256` from a file whose sha1 matched Central's (2026-12-26). Licences:
  Apache-2.0, EPL-2.0 (sisu), MIT (slf4j), BSD-3-Clause (asm). LockGen is compiled in the build
  with `-Xlint:all -Werror`. It returns `ModelSource2`, since `ModelSource` is deprecated in 3.9.
- **Fetch** (`src/autosp/java/fetch.py`, run as `python -I -c` in the autosp-python image under
  `run_fetch`): sees only `urls.txt`, allows Central only, follows no redirect, caps 256 MiB a file,
  8 threads. `maven.fetch` re-hashes every file on the host ("does not match the lock's sha256");
  1 GiB and 10 minutes for the whole download. Cache: `WheelCache` with `.jar`
  (`~/.cache/autosp/jars` or `$AUTOSP_JAR_CACHE`).
- **Unpack** (`maven.unpack`): jars are copied as they are to `<deps>/jars/<group>/<file>`, and
  `classpath.txt` lists `<scope> /deps/jars/...`. `deps.prepared` hands Java plans to
  `maven.prepared` (shared code, one branch). Processor jars are never on a class path.
- **Launcher** (`Deps.java`, `Main.java`): main code compiles against compile + provided; tests
  compile and run against compile + provided + runtime + test. Suite loader: test classes and
  resources first, then the app (main classes, resources, jars). Own files: the app first, so an
  own file can't shadow an app class.
- **TestPlan** (shared): Java `dependencies` is `"off"` or `"auto"` (from autosp-java.lock).
- **check-repo** (`src/autosp/java/repo_check.py`, shared `check_repo.py`): a "java layout" step
  before dependencies refuses `<modules>`, no `src/main/java`, a known source generator plugin
  (openapi, protobuf, jOOQ, ANTLR, JAXB, CXF, Avro, build-helper and others) and an annotation
  processor in the dependencies or `annotationProcessorPaths` (Lombok, MapStruct, AutoValue,
  Immutables, Dagger, JPA metamodel, QueryDSL, RecordBuilder). Causes read from output (matched,
  never followed): Docker or Testcontainers, a missing package or symbol, a class-file version, an
  UnsatisfiedLinkError, a refused connection on a service port, no tests found.
- **testapps/java_sqli_app**: `UserDao` concatenates SQL into a `JdbcTemplate` query; 2 tests on
  in-memory H2. spring-jdbc 7.1.1, h2 2.6.260 (runtime), junit-jupiter 6.1.3 (test). Its
  `autosp-java.lock` (16 jars) was made by `java-lock` on 2026-12-26 and reviewed: spring-jdbc,
  spring-beans, spring-core, spring-tx, commons-logging, jspecify; h2; the JUnit 6.1.3 platform,
  Jupiter, opentest4j, apiguardian. A Docker test re-runs LockGen and compares it with this lock.

Differences from the brief:
- Annotation processors and source generators are refused by check-repo's layout step, not by the
  lock maker; `java-lock` refuses only `<modules>`, other repositories and bad dependencies.
- `java-lock` runs through the project's environment (`uv run`); the system Python has no autosp.

Not covered: Gradle (refused by name), multi-module builds, annotation processors and generated
sources (refused), repositories other than Maven Central, a service the tests need (diagnosed, not
provided).
