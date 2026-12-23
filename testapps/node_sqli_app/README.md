# node_sqli_app

autosp test app (Task 100): SQL text built from user input, so a test that passes a quote in the
input sees it in the query (CWE-89). Each finding's line ends with `// FINDING`. The same bug sits
in a CommonJS file (`src/users.js`), an ES module (`src/report.mjs`), an ES module under
`"type": "module"` with top-level await (`esm/orders.js`), and a JSX file (`src/view.jsx`) that
node --test can't load, so RED's result there is INCONCLUSIVE with the reason stated. Gate 2 uses
the database drivers: `src/db/pg.js`, `src/db/mysql.js` (mysql2) and `src/db/sqlite.js`
(better-sqlite3 13, whose binary ships in the package: no install script). Runs only in autosp's
sandbox.
