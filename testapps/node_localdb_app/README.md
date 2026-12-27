# node_localdb_app

autosp test app (Task 109): a suite that expects its own Postgres at a fixed `localhost` address and
login (`src/db.js`), with its table made by a migration (`scripts/migrate.js`), as many real repos do.
`src/users.js` builds SQL from user input (CWE-89, line marked `// FINDING`). It runs only with
`service_address = "localhost"`, that login and `test_setup = [["node", "scripts/migrate.js"]]`. The
password is a test value for a throwaway database. Runs only in autosp's sandbox.
