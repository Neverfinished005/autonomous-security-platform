# ruff: noqa: UP031, UP032  (the %, .format() and f-string forms are the point of these cases)
"""CWE-89 rule cases (Task 066). DELIBERATELY VULNERABLE - scanner test input only, never run.

`# ruleid: autosp.cwe89.sql-built-from-strings` marks the next line as a required hit and
`# ok: autosp.cwe89.sql-built-from-strings` as a line that must not hit; any other hit fails
tests/test_rules.py. The four string-building forms each appear inline and through a variable,
from a request and from a function parameter.
"""

import sqlite3
import uuid

from flask import request
from psycopg2 import sql
from sqlalchemy import text

conn = sqlite3.connect(":memory:")
cur = conn.cursor()
TABLE = "users"
BY_NAME = "SELECT * FROM users WHERE name = ?"


# ---- request input, each form inline and via a variable ----


def concat_inline() -> None:
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = '" + request.args["name"] + "'")


def concat_variable() -> None:
    q = "SELECT * FROM users WHERE name = '" + request.args["name"] + "'"
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute(q)


def fstring_inline() -> None:
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute(f"SELECT * FROM users WHERE name = '{request.args['name']}'")


def fstring_variable() -> None:
    q = f"SELECT * FROM users WHERE name = '{request.args['name']}'"
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute(q)


def format_inline() -> None:
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = '{}'".format(request.args["name"]))


def format_variable() -> None:
    q = "SELECT * FROM users WHERE name = '{}'".format(request.args["name"])
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute(q)


def percent_inline() -> None:
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = '%s'" % request.args["name"])


def percent_variable() -> None:
    q = "SELECT * FROM users WHERE name = '%s'" % request.args["name"]
    # ruleid: autosp.cwe89.sql-built-from-strings
    cur.execute(q)


# ---- parameter input ----


def find_user(db: sqlite3.Connection, query_string: str) -> list[tuple[int, str]]:
    name = query_string.split("=", 1)[-1]
    sql_text = "SELECT id, name FROM users WHERE name = '" + name + "'"
    # ruleid: autosp.cwe89.sql-built-from-strings
    return db.execute(sql_text).fetchall()


def search(db: sqlite3.Connection, q: str) -> list[tuple[int, str]]:
    # The `%%` LIKE two-step that the old rule missed (vibe-playground app/main.py:130).
    query = "SELECT id, name FROM items WHERE name LIKE '%%%s%%'" % q
    # ruleid: autosp.cwe89.sql-built-from-strings
    return db.execute(query).fetchall()


def partial_fix(db: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    # Phase 0 sqli-format-strip: stripping a keyword is not a fix.
    name = name.replace(" OR ", " ")
    q = "SELECT id, name FROM users WHERE name = '{}'".format(name)
    # ruleid: autosp.cwe89.sql-built-from-strings
    return db.execute(q).fetchall()


def orm_text(session: object, name: str) -> object:
    # ruleid: autosp.cwe89.sql-built-from-strings
    return session.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))


def django_raw(model: object, name: str) -> object:
    # ruleid: autosp.cwe89.sql-built-from-strings
    return model.objects.raw("SELECT * FROM app_user WHERE name = '" + name + "'")


def update_columns(db: sqlite3.Connection, payload: dict[str, str]) -> None:
    # Column names from the request body, collected in a loop.
    parts = []
    for column in payload:
        parts.append(column + " = ?")
    # ruleid: autosp.cwe89.sql-built-from-strings
    db.execute("UPDATE users SET " + ", ".join(parts), list(payload.values()))


# ---- must not be reported ----


def parameterized(db: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()


def parameterized_constant(db: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute(BY_NAME, (name,)).fetchall()


def constant_table(db: sqlite3.Connection) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute("SELECT id, name FROM " + TABLE).fetchall()


def constant_fstring(db: sqlite3.Connection) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute(f"SELECT id, name FROM {TABLE}").fetchall()


def passthrough(db: sqlite3.Connection, statement: str, params: tuple[str, ...]) -> object:
    # A wrapper builds no SQL: the caller's text is reported where the caller builds it.
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute(statement, params)


def numeric(db: sqlite3.Connection, raw_id: str) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute("SELECT id, name FROM users WHERE id = " + str(int(raw_id))).fetchall()


def typed_int(db: sqlite3.Connection, user_id: int) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute(f"SELECT id, name FROM users WHERE id = {user_id}").fetchall()


def by_uuid(db: sqlite3.Connection, raw: str) -> list[tuple[int, str]]:
    # ok: autosp.cwe89.sql-built-from-strings
    return db.execute(f"SELECT id FROM users WHERE key = '{uuid.UUID(raw)}'").fetchall()


def composed(db: object, column: str) -> object:
    # psycopg2's sql module quotes identifiers; no SQL text is built from the value.
    query = sql.SQL("SELECT {} FROM users").format(sql.Identifier(column))
    # ok: autosp.cwe89.sql-built-from-strings
    return db.cursor().execute(query)


# Other clients' method and argument names, for text that reads as SQL (D-209)
def warehouse_delete(client, vector_id):
    sql = f"DELETE FROM memories WHERE id = '{vector_id}'"
    # ruleid: autosp.cwe89.sql-built-from-strings
    client.statement_execution.execute_statement(statement=sql, wait_timeout="30s")


def warehouse_query(client, name):
    # ruleid: autosp.cwe89.sql-built-from-strings
    return client.query("SELECT id FROM users WHERE name = '" + name + "'")


def not_a_database(client, city):
    # ok: autosp.cwe89.sql-built-from-strings
    client.fetch(f"https://weather.example/{city}")
    # ok: autosp.cwe89.sql-built-from-strings
    return client.query(f"weather in {city}")


def graph_query(graph, label):
    # ok: autosp.cwe89.sql-built-from-strings
    return graph.query(f"MATCH (n:{label}) WHERE n.id = $id RETURN n")


def warehouse_bound(client, vector_id):
    # ok: autosp.cwe89.sql-built-from-strings
    client.execute_statement(
        statement="DELETE FROM memories WHERE id = :id", parameters=[vector_id]
    )


def search_vector(value):
    from sqlalchemy import func, text

    # ruleid: autosp.cwe89.sql-built-from-strings
    return func.websearch_to_tsquery(text("'simple'"), text(f"'{value}'"))


def search_bound(value):
    from sqlalchemy import text

    # ok: autosp.cwe89.sql-built-from-strings
    return text("SELECT id FROM users WHERE name = :name").bindparams(name=value)
