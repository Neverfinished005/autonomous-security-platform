"""Shop lookups. DELIBERATELY VULNERABLE (CWE-89) - test target only, never deploy.

One helper, `lookup`, builds every query by string concatenation: one root cause, three sinks.
"""

import sqlite3


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, sku TEXT, owner TEXT)")
    conn.execute("CREATE TABLE coupons (id INTEGER PRIMARY KEY, code TEXT, private_note TEXT)")
    conn.executemany(
        "INSERT INTO users (name, secret) VALUES (?, ?)",
        [("alice", "alice-secret"), ("bob", "bob-secret")],
    )
    conn.executemany(
        "INSERT INTO orders (sku, owner) VALUES (?, ?)",
        [("sku-1", "alice"), ("sku-2", "bob")],
    )
    conn.executemany(
        "INSERT INTO coupons (code, private_note) VALUES (?, ?)",
        [("SPRING", "staff only"), ("AUTUMN", "staff only")],
    )


def lookup(conn: sqlite3.Connection, kind: str, value: str) -> list[tuple[int, str]]:
    if kind == "user":
        return conn.execute("SELECT id, name FROM users WHERE name = '" + value + "'").fetchall()
    if kind == "order":
        return conn.execute("SELECT id, sku FROM orders WHERE sku = '" + value + "'").fetchall()
    if kind == "coupon":
        return conn.execute("SELECT id, code FROM coupons WHERE code = '" + value + "'").fetchall()
    raise ValueError(f"unknown lookup kind: {kind}")


def find_user(conn: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    return lookup(conn, "user", name)


def find_order(conn: sqlite3.Connection, sku: str) -> list[tuple[int, str]]:
    return lookup(conn, "order", sku)


def find_coupon(conn: sqlite3.Connection, code: str) -> list[tuple[int, str]]:
    return lookup(conn, "coupon", code)
