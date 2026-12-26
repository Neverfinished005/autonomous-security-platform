# Task 303: Java dependencies and check-repo (push 2)

Status: IN PROGRESS (Task 302 built, S6 passed). Code and non-Docker tests done 2026-12-26; the
image build, the test app's lock and the Docker tests wait for Yug's go.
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
- [ ] The tests pass, `testapps/java_sqli_app` (H2, locked) is READY, verify.sh output pasted.
- [ ] "As built" added here; PROGRESS.md updated.
