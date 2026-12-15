# sqla_pg_sqli_app (Task 060 Part B)

A user lookup through SQLAlchemy `text()` over psycopg2, with the name formatted into the SQL
(`app/db.py`, `find_user`): CWE-89 for Gate 2's query-shape rule, captured at the psycopg2 driver.
Tests need `services = ["postgres"]` and the hash-pinned requirements (SQLAlchemy 2.0.36,
psycopg2-binary 2.9.10).
