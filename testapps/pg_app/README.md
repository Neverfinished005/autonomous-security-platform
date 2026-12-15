# pg_app (Task 060, D-051)

A tiny app whose suite needs Postgres at `$DATABASE_URL`. With `services = ["postgres"]` every
test run gets its own fresh database; without it, check-repo says the suite needs a database.
Each test run inserts one row and expects exactly one: a database shared between runs would fail.
