"""User lookup on psycopg 3. find_user builds its SQL from the name: SQL injection (CWE-89)."""

import os

import psycopg


def connect() -> psycopg.Connection:
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)


def init_db(conn: psycopg.Connection) -> None:
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT NOT NULL)")
    conn.execute("INSERT INTO users (name) VALUES ('alice'), ('bob')")


def find_user(conn: psycopg.Connection, name: str) -> list[tuple[int, str]]:
    cur = conn.execute(f"SELECT id, name FROM users WHERE name = '{name}'")  # FINDING
    return [(int(r[0]), str(r[1])) for r in cur.fetchall()]
