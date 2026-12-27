# Task 106: native modules for JavaScript (bcrypt, sqlite3 and similar)

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-27 (the founder's instruction is
the spec; this brief records it); built 2026-12-27 (sections 6 and 7). Extends D-104 as D-112.
Builds on Tasks 100 to 105. No model call, no paid service.

## 1. Goal
Task 105's next blocker on two real repos (D: sqlite3@6.0.1, E: bcrypt@5.1.0) is a native module.
Such a package builds or downloads its `.node` file in an install script, and autosp never runs
install scripts (D-048, D-102). autosp supplies the ready-made binary instead.

## 2. Design
- **Install scripts still never run**, not even in the fetch sandbox. No compiling in this task.
- **autosp's own list** `config/node_binaries.toml`: exact `name@version`, platform
  (`linux-x64-glibc`, `linux-arm64-glibc`: autosp's Node images), N-API version (or Node ABI),
  official download URL, sha256, where the archive goes in the package and the exact files it
  holds. Never read from the customer's repo. A person reviews and commits each entry.
- **Fetch** downloads the listed file in the existing fetch sandbox (network, no repo), autosp
  re-hashes it, and the unpack step (network none) writes exactly the listed files into the
  package. The package's install script is exempt from the refusal because the binary replaces it;
  the record says so.
- **Refusals, by name:** a version of a listed package that isn't on the list, with the command to
  run as the fix; a listed binary with no entry for the image's platform; a binary whose N-API
  version is above the Node line's (or whose ABI differs). sqlite3's blanket refusal (D-104) is
  replaced by this.
- **Operator command** `autosp node-binary NAME@VERSION`: reads the package's own manifest from
  the npm registry, finds its official prebuilt binary (node-pre-gyp's `binary` settings, or
  prebuild-install's GitHub release names), downloads it without running anything, checks the
  archive (regular files only, no links, a `.node` file) and prints the entry to add. A package
  with no official prebuilt binary is said to have none; one that ships its binaries inside the
  npm package (node-gyp-build) is pointed at `npm_skip_install_scripts`.
- **Start with** sqlite3@6.0.1 and bcrypt@5.1.0, plus a few other common versions of both.
- **Evidence pack:** every binary supplied this way, with its URL and sha256.
- **Narrowed runs (Task 105's gap):** a verified fix whose suite the operator narrowed says so in
  the PR text and the evidence pack, with what was left out.

## 3. Tests
A wrong hash is refused; an unlisted version is refused with the command; no install script runs
(nothing npm, node-gyp or prebuild-install ever starts; the package holds only the listed files);
both modules load and work on Node 22, 24 and 26 with no network; a binary the Node line can't load
is refused clearly.

## 4. Real check
check-repo again on D and E, using copies with refreshed locks (never the clones); report the next
blocker for each.

## 5. Not in this task
Compiling from source, musl and Windows binaries, suites that start their own services, Redis,
pull requests offering refreshed locks.

## 6. Results (2026-12-27)
check-repo on the Task 105 copies with refreshed locks (`../p5/proj105/js-D`, `js-E`; the clones
untouched), same operator entries as Task 105 plus E's message-only scripts.

| Repo | Task 105 (projected) | Task 106 | Time | Next blocker |
|---|---|---|---|---|
| D (FlowFuse/file-server) | REFUSED: sqlite3@6.0.1 needs its install script | REFUSED: sqlite3@6.0.1's binary needs glibc 2.38, the images have 2.36 | 5 s | glibc: a trixie-based Node image, or the repo on sqlite3 5.1.x |
| E (embbnux/kails) | REFUSED: bcrypt@5.1.0 native, then core-js and es5-ext scripts | NOT READY: dependencies pass (1216 packages, bcrypt from the list); the baseline can't load the tests | 461 s | a Babel build step (tests are ES modules and JSX run by babel-node), then Redis |

- **D:** the only native module is sqlite3@6.0.1. Its official binary loads on glibc 2.38 or newer
  (checked: on autosp's image it fails with `GLIBC_2.38 not found`); autosp refuses it before any
  download, with a fix line that says every image has glibc 2.36. sqlite3 5.1.7 and 5.1.6 load
  (glibc 2.4 / 2.17), tested on Node 22, 24 and 26.
- **E:** bcrypt@5.1.0 comes from the list; core-js@3.28.0 and es5-ext@0.10.62/0.10.64 print
  messages only and are listed by the operator, as in repo A. The baseline then fails loading
  `test/setup.js`: ES `import` syntax in a CommonJS package, a `.babelrc` with preset-react, and
  `npm test` runs mocha through `babel-node`. check-repo's red-loading step already warns about the
  Babel config. Behind it: `setup.js` flushes Redis before every test (Redis, Task 105's list).
- **check-repo gap seen:** E's baseline line says "no tests found by mocha" (ran=0, errors=1),
  but the cause is a module-load error; the excerpt shows only the stack's tail. Not fixed here.

## 7. As built
- `config/node_binaries.toml`: 11 entries, each printed by `autosp node-binary` and checked:
  sqlite3 6.0.1, 5.1.7, 5.1.6 (prebuild-install for 6.0.1 and 5.1.7, node-pre-gyp for 5.1.6),
  bcrypt 5.1.0, 5.1.1 (x64 and arm64) and 5.0.1 (x64 only: the project published no arm64 file).
  sqlite3 6.0.1's sha256 values match GitHub's published asset digests.
- The probe reads N-API version, ABI and glibc from the image (`node -p`): Node 22, 24, 26 give
  N-API 10, ABI 127/137/147, glibc 2.36.
- **Glibc was not in the brief:** found by the Docker test (sqlite3 6.0.1 failed to load), so each
  entry records the oldest glibc it loads on, measured from the `.node` files' `GLIBC_` version
  needs, and autosp refuses a binary the image's glibc is too old for.
- `autosp node-binary`: node-pre-gyp and prebuild-install found from the package's own manifest;
  node-gyp-build packages (bcrypt 6, bufferutil) are pointed at `npm_skip_install_scripts`, since
  their binaries are in the npm package; a package with no install script is said not to be
  native; one with no N-API binary is said to need compiling. Missing platforms are noted as
  comments, not fatal.
- No install script runs: autosp never runs npm; the only sandbox runs are the fetch
  (`node fetch.mjs`) and autosp's extractor; the unpacked packages hold only their own files and
  the listed `.node` files (no node-gyp `build/Makefile` or `config.gypi`).
- Narrowed runs: `tests_left_out` in the verification record (only when set), the fix PR and group
  PR text, and the evidence pack's fix list.
- Not covered: musl and Windows; binaries per Node ABI (the list and check support `abi`; the
  command doesn't make such entries); native packages with no entry; sqlite3 6.0.1 on bookworm;
  repos whose suites need a Babel build step or start their own services; Redis.
