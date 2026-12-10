import sqlite3

from app.db import find_user


def test_finds_existing_user(conn: sqlite3.Connection) -> None:
    assert find_user(conn, "alice") == [(1, "alice")]


def test_unknown_user_returns_nothing(conn: sqlite3.Connection) -> None:
    assert find_user(conn, "mallory") == []
