# Task 054: customer dependencies through a hash-checked wheel cache (Phase P2)

Status: DONE 2026-12-10 (see Result at the end). APPROVED 2026-12-10 with: hashed requirements files and uv.lock (poetry.lock to item 6);
`dependencies = "off"` by default; uv in its own small image, not the test images; and the three
changes below (pip locked down in code, target-platform fetch, BLUE's dependency-file check named).
Window: Phase P, P2 (gaps doc section 7 steps 18 and 21; L2 part b). Decision: D-048 (decided
2026-12-10). Depends on: 053. No migration.

## Goal
A repo whose tests import third-party packages (Flask, Django, SQLAlchemy, pytest plugins) runs
through RED, BLUE, the regression gate, the Tri-Gate and retention, with exactly the wheels its lock
pins, checked by hash. The test sandbox keeps network `none`. Nothing changes for a repo whose
operator hasn't turned dependencies on.

## The proxy question (founder asked what attack it stops)
What could happen in the fetch container without a proxy, given D-048's other controls:
- **Package code running there:** not possible. Wheels only, `--no-deps`, nothing installed or
  imported; pip only downloads.
- **Leaking something secret:** nothing secret is there. No repo files, no tokens, no credentials;
  the only data is the package list, which goes to PyPI anyway.
- **pip sent somewhere else** (an `--index-url` or URL that slipped through): a sanitizer bug. Hashes
  still reject the content, but another host would learn the package list. The sanitizer's tests
  cover this directly.
- **A remote-code bug in pip or Python's TLS/HTTP code**, triggered by a response from PyPI over
  TLS: needs a PyPI compromise plus a pip vulnerability. Only here would a proxy limit what the
  attacker reaches next (cloud metadata, other hosts). Metadata egress is blocked at the host
  anyway (Task 036 requirement).

So the proxy is defence in depth only. Following your rule it is dropped (recorded in D-048). If you
read this differently, say so before approving and I'll add it back as you specified.

## 1. Settings: off unless the operator turns it on
In config/tenant_policies.toml (same layers as 053's test settings):
```toml
[tenant."<id>".repo."owner/name"]
dependencies = "auto"              # "off" (default) | "auto" | ["requirements/test.txt", ...]
```
`auto`: `uv.lock` if present, otherwise `requirements.txt`. A list names hashed requirements files
exactly. `run --dependencies off|auto|<file>` (repeatable) wins over the file.

## 2. Reading the lock (host side, no container needed)
New `src/autosp/deps.py`.
- **Hashed requirements files** (pip-tools, `uv pip compile --generate-hashes`): a strict parser.
  Accepted: comments, `\` continuations, `name==version`, an optional environment marker matched
  against a strict grammar (names, quoted strings, comparisons, and/or, parentheses), and one or
  more `--hash=sha256:<64 hex>`. Anything else (pip options, URLs, `git+`, paths, `-e`, `-r`, `-c`,
  extras with URLs, ranges) is refused with the line number.
- **Unhashed pins:** refused. The message lists every such line and says: "regenerate with
  `pip-compile --generate-hashes` or `uv pip compile --generate-hashes`".
- **uv.lock:** converted to the same hashed format by `uv export --frozen --no-emit-project
  --all-groups --format requirements-txt` in a no-network sandbox that sees only `pyproject.toml`
  and `uv.lock`. uv lives in its own image, `autosp-uv:<inputs hash>` (digest-pinned python base +
  hash-pinned uv wheel, docker/uv/), used for nothing else; the D-047 test images stay as they are.
  Its output then goes through the same strict parser.
- The requirements file pip reads is **rendered by autosp from the parsed fields** (name, version,
  marker, hashes, each matched by its own pattern), never copied from the repo, so no option line
  can reach pip.
- Markers are kept and evaluated by pip inside the target image, so the right packages are picked
  for Linux and the repo's Python.

## 3. Fetch (the only step with network)
- One function in docker_runner.py builds the fetch argv: every existing hardening flag, network
  `bridge`, the repo's autosp-python image. `SandboxSpec` keeps refusing any network but
  `none`/`autosp-int-*`; a test proves a test spec can't get `bridge`.
- **pip is locked down in code.** The command is built by one function in deps.py and its flags are
  constants, with no parameter that changes them: `python -m pip download --isolated --no-deps
  --only-binary=:all: --require-hashes --index-url https://pypi.org/simple --no-cache-dir`, then
  the target flags below, `-r /workspace/req.txt -d /workspace/out --find-links /workspace/have`.
  `--isolated` makes pip ignore environment variables and config files, so pip uses only that
  index even if something slipped past the input check. **Test (Docker):** the fetch runs with
  `PIP_INDEX_URL` and `PIP_CONFIG_FILE` (a pip.conf naming another, unreachable host) injected into
  the container, and still downloads from PyPI.
- **Wheels for the test image's platform, not the host's.** Before fetching, autosp asks the run's
  test image for its tags (`pip._vendor.packaging.tags.sys_tags()` run inside the image, network
  `none`) and passes `--platform` (each compatible platform, in order), `--python-version`,
  `--implementation` and `--abi` from that answer. A package with no wheel for that target is
  refused and named, the same as one with no wheel at all. **Tests:** a unit test where the probe
  reports manylinux/cp313 and the host is Windows, checking the argv carries the image's tags and
  none of the host's; a Docker test where a Windows-only wheel (pywin32) is refused by name.
- Its workspace holds only our rendered requirements list and wheels copied from the cache.
- After the run, autosp re-hashes every file in `out/` against the requirement's allowed hashes;
  anything unexpected fails the fetch.
- Limits: 400 wheels, 1 GiB, 10 minutes. An sdist-only package: pip refuses under
  `--only-binary`, and autosp turns that into "no wheel for <name>==<version>; autosp does not build
  packages".

## 4. Shared wheel cache
- `~/.cache/autosp/wheels/<sha256>/<wheel file name>` (`AUTOSP_WHEEL_CACHE` overrides). Shared by
  all tenants (D-048, timing exposure accepted).
- Write: temp file in the same directory, `fsync`, then `os.replace`. A crash leaves at most a stray
  temp file, never a half-written wheel under its final name.
- Read: re-hash every time a wheel leaves the cache (into a fetch or unpack workspace). A mismatch
  deletes that entry and fetches the wheel again; a second mismatch fails the run.

## 5. Unpack (network `none`)
`python -m pip install --isolated --no-index --find-links /workspace/wheels --no-deps
--require-hashes --no-compile --target /workspace/site -r /workspace/req.txt`, in the same image, with
the wheels re-hashed from the cache. Installing a wheel runs no package code. The `site` directory
becomes the job's dependency directory.

## 6. Tests use it read-only
- TestPlan gains the dependency directory. Every SandboxSpec built from a plan gets one read-only
  extra mount at `/deps` and `PYTHONPATH=/deps`.
- `_check_mount_source` gains exactly one allowed root besides the workspace: directories created
  by autosp under its own `autosp-deps-` prefix. A test spec still can't mount anything else.
- The repo's own pinned pytest (if its lock has one) shadows the image's, which is what the repo
  expects. pytest plugins in the lock load from their entry points as usual.
- Fetch and unpack happen once per run, after the scope and image checks and before any model call.
  The directory lives for the run. Retention repeats it on the merged tree (cache hits).

## 7. BLUE and dependency files
A fix tested against the original lock must not ship a different one. They can't go in
PROTECTED_GLOBS, because the dependency-upgrade path (remediate_deps.py) sends its requirements
change through the same patched tree. Enforced in two places in code:
- `policy.is_dependency_file(path)`: `requirements*.txt`, `requirements/*.txt` (any depth),
  `uv.lock`, `poetry.lock`, `Pipfile`, `Pipfile.lock`, case-insensitive.
- **BLUE's write tool** (agents/blue.py, the `write_file` handler, next to the protected-path check)
  refuses such a path, logs it in `rejected_tool_calls`, and the file stays unchanged.
- **The code-fix path** (pipeline.py, where BLUE's patch is accepted, before the regression gate)
  rejects any BluePatch whose changed files include a dependency file: the job escalates with the
  reason. This catches a patch however it was produced. The dependency-upgrade path builds its own
  patch in remediate_deps.py and never passes this check.
- **Tests:** tests/test_blue.py: a script writing `requirements.txt` and `uv.lock` gets both refused
  and the patch contains neither. tests/test_pipeline.py: a code-fix BluePatch touching
  `requirements-dev.txt` escalates before the regression gate. tests/test_remediate_deps*.py still
  pass unchanged.
Dependency-upgrade jobs run without the dependency directory in P2 (D-048: unchanged until step 33).

## 7a. Record
An audit event `dependencies.prepared`: the lock file's path and sha256, the source (requirements /
uv.lock), and every wheel's file name and sha256. The evidence pack lists the count and links the
event. No migration: the audit log already holds JSON.

## Answers (founder, 2026-12-10)
1. **Lock scope:** hashed requirements files and uv.lock; poetry.lock in item 6. uv in its own
   image, not the test images.
2. **Default:** `dependencies = "off"` everywhere, turned on per repo by the operator.

## Not in this task
A proxy. Building sdists. Private indexes and private packages. Installing the repo itself
(`pip install -e .`): a src-layout project sets `pythonpath` in its pytest config, and P3's
check-repo will say when imports fail. poetry.lock (item 6). Dependency-upgrade jobs with the cache
(step 33). Hash at first fetch.

## Acceptance criteria
- [ ] Parser tests: every refused form (options, URLs, git, paths, ranges, bad markers) with its line
      number; unhashed pins listed with the fix command; markers kept.
- [ ] Sandbox policy tests: only the fetch builder gets `bridge`; a SandboxSpec with `bridge` is
      refused; `/deps` mount allowed only from an `autosp-deps-` directory and only read-only.
- [ ] Cache tests: atomic write (a temp file is never read as a wheel), re-hash on every read, a
      corrupted entry re-fetched once and then refused.
- [ ] Docker tests (CI fetches from PyPI): a new testapp whose tests import one pure-Python wheel and
      one compiled wheel (an extension module loaded from the read-only mount) goes RED E2 -> BLUE ->
      regression PASS -> VERIFIED_FIXED; an sdist-only pin and an unhashed pin are refused before any
      model call; a uv.lock repo is converted and runs.
- [ ] BLUE's write tool refuses dependency files in code-fix jobs; the dependency-upgrade path is
      unchanged (its tests still pass).
- [ ] `dependencies = "off"` (default) changes nothing: full suite green.
- [ ] Runbook, partner limits line, architecture doc, PROGRESS, gaps doc section 7 (steps 18, 21)
      updated.
- [ ] `bash scripts/verify.sh` green, output pasted, last line "recorded for <sha>".

## Plan
1. Parser and settings, tests first (refusals, markers, messages).
2. Cache with atomic write and re-hash on read, tests first.
3. Fetch builder in docker_runner and the `/deps` mount rule, policy tests first.
4. Unpack, TestPlan wiring at the existing call sites, pipeline and retention hooks, audit event.
5. uv export conversion in its own autosp-uv image (approved answer 1; not the test images).
6. BLUE's dependency-file refusal; testapp and Docker end-to-end tests.
7. Docs, PROGRESS, verify.sh, push.

## Result (2026-12-10)
Built as approved: src/autosp/deps.py, the `run_fetch` builder and `/deps` mount rule in
sandbox/docker_runner.py, TestPlan `dependencies`/`deps_dir`, `run --dependencies`, the
`dependencies.prepared` audit event and an evidence-pack section, `policy.is_dependency_file` with
BLUE's write_file refusal and the pipeline check, the autosp-uv image, testapps/deps_sqli_app and
testapps/deps_uv_app. Tests: tests/test_deps.py, test_sandbox_policy.py, test_blue.py,
test_pipeline.py.

Where it differs from the brief:
- The cache is tried on its own first. pip prefers the index over `--find-links` even for the same
  file, so a fetch with both downloaded everything again. Now: if the cache holds wheels for the
  lock, a `pip download --no-index --find-links /workspace/have` runs with network `none`; only if
  that fails does the networked fetch run (fixed flags, PyPI only, no `--find-links`). A lock the
  cache holds only in part is downloaded whole (marked `shortcut:` in the code).
- A corrupted cache entry is deleted on read and the wheel is fetched again from PyPI; the fresh
  download is re-hashed, and a mismatch there fails the run. No separate "second mismatch" counter.
- The sdist-only refusal test uses pywin32==311 (Windows wheels only) on the Linux image: the same
  `--only-binary=:all:` path and the same "no wheel for <name>==<version>; autosp does not build
  packages" message. Resolving a real sdist-only pin for a fixture was refused by the session's
  automatic permission check and not retried; a dedicated sdist fixture needs the founder's go-ahead.
- On Windows the cache path uses the `\\?\` long-path prefix: <root>/<sha256>/<wheel name> passed
  260 characters under pytest's temp folders.
- `doctor`'s "test images" check also requires the uv image.
