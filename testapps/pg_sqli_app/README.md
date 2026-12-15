# pg_sqli_app (Task 060 Part B)

A user lookup on psycopg 3 with string-built SQL (`app/db.py`, `find_user`): a CWE-89 finding for
Gate 2's query-shape rule on Postgres. Tests need `services = ["postgres"]` and the hash-pinned
requirements (psycopg 3.2.3).
