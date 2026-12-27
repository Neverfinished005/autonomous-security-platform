# Task 106: native modules for JavaScript (bcrypt, sqlite3 and similar)

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-27 (the founder's instruction is
the spec; this brief records it). Extends D-104 as D-112. Builds on Tasks 100 to 105. No model
call, no paid service.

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
