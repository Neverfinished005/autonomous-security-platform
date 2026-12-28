# Task 200: the TypeScript pack (plan for Tasks 200-204, and Task 200 itself)

Owner: Rudra (TypeScript pack, D-100). Status: APPROVED 2026-12-26 with Rudra's answers (below),
recorded as D-200; Task 200 BUILT. Section 6 names what touches the founder's Node base. Builds on Task 100 (Node base,
D-101 to D-105), Task 101 (XSS and command injection for Node), Tasks 102-104 (npm, pnpm and yarn
locks). No model call, no paid service, no new Python or npm dependency for autosp.

## Rudra's answers (2026-12-26); they override the proposal below where they differ
1. RED's test: the proposal ("do what fits best"): CommonJS `.test.cjs` that requires the `.ts` code.
2. Non-erasable syntax: the proposal ("do what fits best"): the repo's own `typescript` from its
   lock, those files only, with source maps for E2 (Task 201).
3. A fix that adds type errors: REGRESSION, the fix fails.
4. `.tsx`: refused by name for now.

## As built

### Task 200 (2026-12-26): TypeScript on the Node base
Tested in tests/test_typescript_pack.py (Docker: the three Node images).
- **`docker/node-test/autosp/ts-hooks.cjs`:** one `module.registerHooks` resolve hook. Only after
  Node's own resolution throws `MODULE_NOT_FOUND`/`ERR_MODULE_NOT_FOUND`: relative, absolute and
  `file:` specifiers try the `.ts`/`.mts`/`.cts` twin of a `.js`/`.mjs`/`.cjs` import, then the
  path itself, path + extension, path/index + extension; bare specifiers try tsconfig `paths`
  (longest prefix before `*` wins, targets in order, relative to `baseUrl` or else to the file that
  sets `paths`) and then `baseUrl`. The tsconfig is the nearest `tsconfig.json` above the importing
  file, read with comments and trailing commas, `extends` as a string or a list, relative or from
  `node_modules`, at most 10 deep. A `.d.ts` is never returned, nor any file outside the root
  (`AUTOSP_TS_ROOT`, default `/workspace`); otherwise Node's original error stands. The hook hands
  `require()` a path, not a `file:` URL.
- **`src/autosp/lang/typescript.py`:** `TypeScriptPack(JavaScriptPack)` / `TYPESCRIPT`, registered
  in `get_pack`. `node_options` (`--require /opt/autosp/node/ts-hooks.cjs`); `install_tracer` puts
  the hook before `trace.cjs` in one `NODE_OPTIONS`; `red_note` adds the TypeScript sentence;
  `load_problem` reads non-erasable syntax, `.tsx` and TypeScript inside `node_modules` before
  JavaScript's reasons. `repo_warnings(repo)` for check-repo: `.tsx` files, files with enums,
  parameter properties, decorators or namespaces (`declare` forms and `.d.ts` files don't count),
  aliases in a TypeScript jest or vite config.
- **Shared, one line each (founder's base, D-100):** `testplan.NODE_LANGUAGES` gets `typescript`;
  `TestPlan.env` adds the pack's `node_options` as `NODE_OPTIONS` (already reserved from a repo's
  `test_env`); `JavaScriptPack.node_options = ""`; check-repo's `red loading` step appends
  TypeScript's warnings for a TypeScript plan.
- **Checked on the real images:** testapps/ts_plain_app (imports `./text.js` for `text.ts`, an
  extensionless `../src/words`, the alias `@lib/*` from `tsconfig.base.json` through `extends`)
  passes 3 of 3 under node --test on Node 22, 24 and 26, and the same suite can't load without
  the hook; RED's CommonJS test loads the `.ts` code; the hook's 13 cases (twin, extensionless,
  index, `.mts`, `.cts`, paths, exact alias, `baseUrl` from an `extends` in `node_modules`, an ES
  module package, an alias to `/etc` refused, `.d.ts` refused, a missing file, a real package).
- **Rebased 2026-12-28** on Tasks 105-109 and Java (302-304): the same tests pass on the Debian
  trixie Node images of Task 108. `TestPlan.env` is also what D-116's `test_setup` commands get.
- **Not yet (Tasks 201-204):** non-erasable syntax (INCONCLUSIVE, named); `run` still refuses
  TypeScript before any model call, because `checks_for("typescript")` has no verifier checks
  until Task 202; npm findings of a TypeScript repo (`pipeline.py:697`) and retention (Task 204).

### Task 201 (2026-12-28): the repo's own compiler, source-mapped E2, RED
Tested in tests/test_typescript_red.py (Docker: compilers installed from their locks).
- **Changed from the plan (D-201):** every `.ts` file is compiled when the repo has a usable
  `typescript`, not only files with non-erasable syntax.
- **`ts-hooks.cjs`:** a load hook. A file in a `"type": "module"` package, an `.mts` file, or one
  that uses `import.meta` becomes an ES module; everything else CommonJS. From the tsconfig:
  `target` (only to decide `useDefineForClassFields`), `experimentalDecorators`,
  `emitDecoratorMetadata`, `esModuleInterop`, and `verbatimModuleSyntax` for ES modules.
- **`trace.cjs` (founder's, D-100):** a compiled file is read through its source map; every other file
  exactly as before.
- **check-repo:** no warning about enums, decorators and the like when package.json has typescript.
- **Not covered:** top-level `await` in a package without `"type": "module"` (compiled as CommonJS,
  so it fails to load); `const enum` values imported from a package's `.d.ts`; type errors, which
  this never reports (the type check is Task 203).
- **For Task 202:** TypeScript 7 starts its native compiler as a child process. The command-injection
  rule records every process start, so it must not count that one.

### Task 202 (2026-12-28): Gate 2 for SQL injection, XSS and command injection
Tested in tests/test_typescript_gate2.py (Docker, better-sqlite3, compilers from their locks).
- `src/autosp/verifier/typescript_checks.py`: `TypeScriptChecks(JavaScriptChecks)`, registered in
  `checks_for`. `run` now accepts TypeScript.
- Samples: `testapps/ts_sqli_app/src/web/`.
- **Not covered:** pg and mysql2 from TypeScript aren't tested separately (same drivers and rule as
  Task 100); HTML returned by a class method (D-202, open for the founder).

### Task 203 (2026-12-28): Gate 3 and the whole pipeline
Tested in tests/test_typescript_gate3.py, tests/test_typescript_gate2.py and tests/test_rules.py.
- `rules/typescript/` (JavaScript's rules plus `autosp.audit.method`), `verifier/typecheck.py`,
  `TypeScriptChecks.audit_diff`. D-203 has the rules.
- Shared, for the founder: `javascript_checks.audit_diff` takes the file types and the rules folder
  (JavaScript's by default); `undeclared` also reads .ts files; trigate runs the type check for
  TypeScript only; `tsconfig*.json` joins `PROTECTED_GLOBS`.
- **Not covered:** only the tsconfig.json at the repo root is checked, not project references or other
  configs; a fix that hides a type behind `any` isn't flagged; .tsx.

## 1. Goal
A TypeScript repo gets what a JavaScript repo gets today: its tests run, RED reproduces a finding
in `.ts` code with E2 evidence, BLUE's fix goes through all three gates (SQL injection, XSS and
command injection, opt-in as for JavaScript), dependency upgrades work, and a verified fix opens a
PR. TypeScript code runs as JavaScript on the founder's Node base; this pack adds only what
TypeScript needs on top (D-100): loading `.ts` files, tsconfig, and type checks.

## 2. Tested before writing this (2026-12-26)
On the three pinned images (node 22.24.0, 24.24.0, 26.15.1), network none:
- **Type stripping is on by default** (`process.features.typescript === "strip"`). `require()` of a
  `.ts` file works, from CommonJS and ES modules. Stripping keeps every offset: the stripped text
  has the same length and lines as the file (`module.stripTypeScriptTypes`).
- **V8 coverage of a stripped `.ts` file is in the file's own offsets**: the script's URL is the
  `.ts` file, and the range of `function q(name: string): string {` starts on that exact text. So
  `trace.cjs` (D-103) works on `.ts` files unchanged.
- **Real-world imports fail without help**: `import "./util"` and `import "./util.js"` (the usual
  TypeScript spellings for `util.ts`) are `ERR_MODULE_NOT_FOUND`, and `require("./util")` is
  `MODULE_NOT_FOUND`. A resolve hook through `module.registerHooks` (present on all three) that
  tries `.ts`/`.mts`/`.cts` and `index.ts` after Node's own resolution fails fixes all of them,
  including a `require()` from a hand-made `Module` the way `red-driver.cjs` compiles RED's test.
  The hook must hand `require()` a path, not a `file:` URL (a URL fails there).
- **Not erasable**: `enum` and constructor parameter properties are
  `ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX` in strip mode on all three (so are namespaces with values and
  decorators). Node 26 removed `stripTypeScriptTypes(..., { mode: "transform" })`, so Node itself
  can't compile them on every supported line.

## 3. What exists and what's missing
- **Exists (founder's base):** images, versions, runners and reporters (`node/images.py`,
  `node/runners.py`, `runners.command(..., node_flags=)`); npm/pnpm/yarn installs from the lock;
  `JavaScriptPack` (to subclass, D-100); the tracer; `red-driver.cjs` and the three Gate 2 oracles;
  `JavaScriptChecks`; `rules/javascript/` (taint rules, audit inventory); retention for
  JavaScript; check-repo's Node steps. `testplan.NODE_LANGUAGES` is where TypeScript joins the base.
- **Missing, by place:**
  1. `lang/`: no `typescript` pack. `get_pack("typescript")` raises.
  2. Loading: no resolve hook (section 2), no tsconfig `paths`/`baseUrl`, no compiler for
     non-erasable syntax.
  3. `verifier/checks.py`: no `typescript` checks, so `run` refuses TypeScript before any model
     call (pipeline `_check_test_image`).
  4. `rules/`: Semgrep rules are `languages: [javascript]`; `rescan.rules_for("typescript")` falls
     back to the Python rules at top level.
  5. No type check of BLUE's patch.
  6. `policy.PROTECTED_GLOBS`: tsconfig files aren't protected, so BLUE could loosen `strict`.
  7. `pipeline.py:697` and `retention.py:363` test `language == "javascript"` only.
  8. check-repo: no TypeScript warnings (non-erasable syntax with no compiler in the lock, `.tsx`,
     path aliases it can't follow).

## 4. Design (proposed)
- **How a repo becomes TypeScript:** the operator sets `language = "typescript"` (tenant policy or
  `--language`), as for JavaScript. Never guessed from repo files.
- **Loading (`docker/node-test/autosp/ts-hooks.cjs`, preloaded with `--require`):** one
  `module.registerHooks` resolve hook, run only after Node's own resolution fails: relative and
  absolute specifiers try `X.ts`, `X.mts`, `X.cts`, `X/index.ts`, and `X.js`/`.mjs`/`.cjs` map to
  the `.ts` twin; tsconfig `paths` and `baseUrl` (the repo's `tsconfig.json` and its relative or
  `node_modules` `extends` chain, comments allowed) map aliases. Never resolves outside
  `/workspace` and the read-only `node_modules`. Erasable files are left to Node's own stripping,
  so offsets stay exact.
- **Non-erasable files (Q2):** a load hook compiles only those files with the repo's own
  `typescript` package from its lock (`transpileModule`, the repo's compiler options, an inline
  source map). The tracer maps V8 offsets back through that map (Node's built-in
  `module.SourceMap`), so E2 still names the finding's own line; a file it can't map is "unknown",
  never "yes". With no `typescript` in the lock: INCONCLUSIVE, naming the file and the syntax.
- **RED's test (Q1):** CommonJS `*.test.cjs` run with node --test, as for JavaScript; it
  `require()`s the `.ts` code. Everything downstream (PAYLOAD line, the Gate 2 driver, write_test
  schema, retention's file) is reused unchanged.
- **`TypeScriptPack(JavaScriptPack)`:** id `typescript`; `install_tracer` puts `ts-hooks.cjs`
  before `trace.cjs` in `NODE_OPTIONS`; a plain test run gets the hook through `node_flags`;
  `red_note` adds "the code under test is TypeScript: require the .ts file, write JavaScript";
  `load_problem` adds the TypeScript reasons (non-erasable syntax with no compiler, `.tsx`).
- **Verifier (`TypeScriptChecks(JavaScriptChecks)`):** the same three Gate 2 rule ids and payload
  corpus as JavaScript (the code under test runs as JavaScript; the oracles need only the hook).
  Gate 3: `rules/typescript/` (cwe89, cwe78, cwe79 and `audit/inventory.yml`, the JavaScript
  rules re-tested with `languages: [typescript]` and TypeScript cases: class methods, decorators,
  typed arrow functions, `export default class`).
- **Type check (Q3):** when the lock has `typescript` and the repo has a tsconfig, Gate 3 runs the
  repo's own `tsc --noEmit -p <tsconfig>` on the original and on the patched tree (network none,
  node_modules read-only, 10 minutes). A new error in a file the patch changed is REGRESSION
  ("the fix breaks the types: <file>:<line> TS<code>"). Errors already on the original don't
  count. No typescript, no tsconfig or a tsc crash: "types not checked", stated in the record and
  the evidence pack, never a pass of that check.
- **Protected paths:** `tsconfig*.json` joins `PROTECTED_GLOBS` (shared, founder named).
- **Out of scope, refused by name:** `.tsx` (Q4), project references (`tsc -b`), `rootDirs`, Deno
  and Bun repos, decorators metadata that needs `reflect-metadata` emitted by a full build.

### Tasks, one push each (founder's rule, 2026-12-23)
| Task | What | Tested by |
|---|---|---|
| 200 | `TypeScriptPack` registered, `NODE_LANGUAGES` gets `typescript`, `ts-hooks.cjs` (resolve, tsconfig paths), check-repo's TypeScript warnings | unit tests for the hook's cases; Docker: `testapps/ts_plain_app` READY under node --test on 22, 24, 26; a repo with aliases; ESM and CommonJS packages |
| 201 | Non-erasable files through the repo's `typescript`, source-mapped tracer, RED and E2 for TypeScript | Docker: RED with a scripted model on `testapps/ts_sqli_app` (E2 yes); a NestJS-style class with parameter properties and decorators |
| 202 | `TypeScriptChecks`, Gate 2 for SQLi, XSS, command injection through the JavaScript oracles | known-bad fix tables on real better-sqlite3 and pg; `ts_xss_app`, `ts_cmdi_app` |
| 203 | Gate 3: `rules/typescript/`, the audit on TypeScript, the type check, protected tsconfig, the whole pipeline (scripted models) | rule cases; known-bad fixes (string-built SQL, stub, removed export, a fix that breaks types); verified fix and PR |
| 204 | npm/pnpm/yarn upgrades (`SCA`) and the regression-test PR for TypeScript repos, evidence pack wording, docs | the lodash upgrade on a TypeScript app; a retained test that loads `.ts` |

## 5. Questions for Rudra
1. **RED's test format:** CommonJS `.test.cjs` that requires the `.ts` code (proposed: every Gate
   2 driver, the PAYLOAD rule and retention are reused as they are), or a TypeScript `.test.ts`
   (feels more native to a TypeScript team, but each of those pieces needs a TypeScript twin)?
2. **Enums, parameter properties, decorators:** compile those files with the repo's own
   `typescript` from its lock, with source maps for E2 (proposed; NestJS and Angular code needs
   it), or refuse them as INCONCLUSIVE?
3. **A fix that adds type errors:** REGRESSION, so the fix fails (proposed), or only a note for the
   reviewer?
4. **`.tsx`:** refuse by name now (proposed; server-side TSX is rare for these bug classes), or
   compile it through the same `typescript` path in Task 201?

## 6. Touches the founder's base (named in each commit, D-100)
- A new file in the image folder, `docker/node-test/autosp/ts-hooks.cjs` (TypeScript's own file;
  the image rebuild picks it up).
- `trace.cjs` gains source-map lookup for a compiled file (Task 201; D-100 assigns source maps to
  TypeScript; JavaScript's behaviour unchanged, its tests must still pass).
- `testplan.NODE_LANGUAGES`, `policy.PROTECTED_GLOBS`, `pipeline.py:697`, `retention.py:363`,
  `checks_for`, `get_pack`: one line each.
- Nothing in npm installs, runners, reporters or the oracles changes.

## 7. Not covered (for later)
Browser-only code; Deno, Bun; monorepos and project references; a success rate on real TypeScript
repos (waits for the paid key, as P5 does).
