"""Views. DELIBERATELY VULNERABLE (CWE-89) - test target only, never deploy."""

import sqlite3
import threading


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT, secret TEXT)")
    conn.executemany("INSERT INTO users VALUES (?, ?)", [("alice", "a"), ("bob", "b")])
    return conn


def login(form: dict[str, str]) -> list[tuple[str, ...]]:
    name = form.get("username", "")
    if not name:
        return []
    query = (
        "SELECT name FROM users "
        f"WHERE name = '{name}'"  # FINDING
    )
    return _db().execute(query).fetchall()


def health(form: dict[str, str]) -> list[tuple[str, ...]]:
    return [("ok",)]


def report(form: dict[str, str]) -> list[tuple[str, ...]]:
    out: list[tuple[str, ...]] = []
    worker = threading.Thread(target=lambda: out.extend(login(form)))
    worker.start()
    worker.join()
    return out
