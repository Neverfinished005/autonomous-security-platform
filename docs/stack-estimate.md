# Stack estimate: JavaScript/TypeScript, Java, Go (one page, no build)

Status: estimate for partner targeting, 2026-10-15. Outreach prioritises Python teams for now.
All numbers are **rough engineering days for one developer who knows this codebase**. They're
UNVERIFIED planning figures, not measured.

## What is Python-specific today
- **Language-neutral already:**
  - SARIF/osv ingest and triage;
  - the state machine, DB, audit log, GitHub flow, reports and cost;
  - the Semgrep re-scan (Gate 3) and osv-scanner (dependency Gate 1);
  - the sandbox *policy*.
- **Python-specific, so needed again per language:**
  1. **Sandbox image and offline dependencies.** Tests run with no network. Python's stdlib-only
     test apps hid this cost. npm, Maven and Go modules need a pre-populated dependency cache per
     repo, or a controlled fetch before the network is cut. This is the biggest single item.
  2. **Test runner and result parsing.** Today it's `unittest` output (`unittest_output.py`) plus
     the baseline test-count guard.
  3. **RED:** the prompt (unittest, `PAYLOAD` constant), the test-file name rule, and the "test
     imports the target module" check (Python `ast`).
  4. **BLUE:** protected test paths and suppression markers (`# nosec` becomes
     `// eslint-disable`, `@SuppressWarnings`, `//nolint`).
  5. **Gate 2:**
     - substituting `PAYLOAD` in RED's test (Python `ast`);
     - the XSS rule's generated test (Python template; the HTML structure check itself carries
       over);
     - the SQLi rule's statement capture (wraps Python `sqlite3`; per language this means the
       driver: pg/mysql2/better-sqlite3, JDBC, `database/sql`).
  6. **Gate 3 diff audit:** removed public functions, stubbed bodies, string-built SQL, unescaped
     HTML. Python `ast` today. Per language this needs a parser, likely tree-sitter (a new
     dependency, to be justified then).
  7. **Dependency upgrades:** an exact-pin planner for `requirements` files. Per ecosystem: lockfile
     regeneration (which needs a registry) and the "a test imports the package" check.
  8. **Test apps, corpora, fixtures and a free-tier baseline** (5 runs per class) per language.
- **One-off before the first new language: about 5 days** to put items 1-7 behind a per-language
  interface ("language pack") and keep Python passing unchanged.

## Estimate per language (days, after the one-off)
| Item | JS/TS (Node, Jest/Vitest) | Java (Maven/Gradle, JUnit 5) | Go (go test) |
|---|---|---|---|
| 1 Sandbox image + offline deps | 3 | 5 (large caches, slow builds) | 2 |
| 2 Runner + result parsing | 2 (+2 for a TS compile step) | 2 (Surefire XML) | 1 (`go test -json`) |
| 3-4 RED / BLUE rules | 2 | 3 | 2 |
| 5 Gate 2 (mutation, XSS template, SQL capture) | 4 | 5 | 3 |
| 6 Gate 3 diff audit (parser) | 3 | 4 | 3 |
| 7 Dependency upgrades | 3 (npm/yarn/pnpm lockfiles) | 4 (Maven + Gradle) | 2 (go.mod/go.sum) |
| 8 Test apps + baseline | 3 | 4 | 3 |
| **Total** | **about 20-22** | **about 27-30** | **about 16-18** |

Add about 30% for unknowns on the first new language (the language-pack interface will need
adjusting), so the first one lands at roughly **26-29 days for JS/TS** or **21-23 for Go**.

## Which partners to target after Python
1. **JS/TS first**, if the goal is market reach. It's the largest web codebase population, and XSS
   (already a strong class for us) matters most there. The cost is mostly offline npm installs and
   framework variety (Express vs Next.js server code).
2. **Go second**, the cheapest. It has a single test runner, little framework spread, and a
   standard `database/sql` hook point for the SQLi rule. But XSS is rarer in Go (`html/template`
   escapes by default), so the classes we can sell there are mostly SQLi, IDOR and dependencies.
3. **Java last.** It has the highest cost per class (build tooling, Spring's indirection, slow
   sandbox runs that also raise cost per fix), but strong demand in enterprise. Worth it once a
   paying Java partner is in sight.

## Risks that could move these numbers
- Partner repos whose tests need services (a real Postgres, Redis) in the sandbox. That's
  unsupported today in every language, Python included.
- Monorepos and custom build scripts.
- Free-tier model quality on languages other than Python, which hasn't been measured yet.
