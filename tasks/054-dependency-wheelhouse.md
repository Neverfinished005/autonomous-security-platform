# Task 054: customer dependencies through a hash-checked wheel cache (Phase P2)

Status: BRIEF, awaiting founder approval. Nothing built.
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
- **uv.lock** (question 1): converted to the same hashed format by `uv export --frozen
  --no-emit-project --all-groups --format requirements-txt` in a no-network sandbox that sees only
  `pyproject.toml` and `uv.lock`. Its output then goes through the same strict parser.
- Markers are kept and evaluated by pip inside the target image, so the right packages are picked
  for Linux and the repo's Python.

## 3. Fetch (the only step with network)
- One function in docker_runner.py builds the fetch argv: every existing hardening flag, network
  `bridge`, the repo's autosp-python image, a fixed command:
  `python -m pip download --isolated --no-cache-dir --index-url https://pypi.org/simple
  --only-binary=:all: --require-hashes --no-deps -r /workspace/req.txt -d /workspace/out
  --find-links /workspace/have`. Its workspace holds only our checked requirements list and wheels
  copied from the cache. `SandboxSpec` keeps refusing any network but `none`/`autosp-int-*`; a test
  proves a test spec can't get `bridge`.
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
BLUE's write tool refuses dependency files (`requirements*.txt`, `requirements/*.txt`, `uv.lock`,
`poetry.lock`, `Pipfile.lock`) in code-fix jobs: a fix tested against the original lock must not
ship a different one. They can't go in PROTECTED_GLOBS, because the dependency-upgrade path
(remediate_deps.py) sends its requirements change through the same patched tree. Dependency-upgrade
jobs run without the dependency directory in P2 (D-048: unchanged until step 33).

## 7a. Record
An audit event `dependencies.prepared`: the lock file's path and sha256, the source (requirements /
uv.lock), and every wheel's file name and sha256. The evidence pack lists the count and links the
event. No migration: the audit log already holds JSON.

## Questions
1. **Lock scope.** Recommended: hashed requirements files plus `uv.lock` (via `uv export`), which
   means adding a hash-pinned `uv` wheel to the D-047 test images (a few MB per image, amending
   D-047's image contents). poetry.lock moves to item 6: I haven't confirmed that its format
   carries per-package platform markers, and without them autosp can't choose the right packages
   for Linux and the target Python. The alternative is hashed requirements files only in P2.
2. **Default.** Recommended: `dependencies = "off"` for every existing tenant and repo, on per repo.
   This keeps testapps/ and today's runs unchanged.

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
5. uv export conversion (if question 1 is approved), uv in the test images.
6. BLUE's dependency-file refusal; testapp and Docker end-to-end tests.
7. Docs, PROGRESS, verify.sh, push.
