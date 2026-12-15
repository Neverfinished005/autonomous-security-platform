import os

import psycopg


def connect() -> psycopg.Connection:
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)


def add_note(conn: psycopg.Connection, text: str) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS notes (text TEXT NOT NULL)")
    conn.execute("INSERT INTO notes (text) VALUES (%s)", (text,))


def count_notes(conn: psycopg.Connection) -> int:
    row = conn.execute("SELECT count(*) FROM notes").fetchone()
    return int(row[0]) if row else 0
