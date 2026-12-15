"""User lookup through SQLAlchemy over psycopg2. find_user formats the name into SQL (CWE-89)."""

import os

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.pool import NullPool


def engine() -> Engine:
    url = os.environ["DATABASE_URL"].replace("postgresql://", "postgresql+psycopg2://", 1)
    return create_engine(url, poolclass=NullPool)  # no connection outlives a call


def init_db(eng: Engine) -> None:
    with eng.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS users"))
        conn.execute(text("CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT NOT NULL)"))
        conn.execute(text("INSERT INTO users (name) VALUES ('alice'), ('bob')"))


def find_user(eng: Engine, name: str) -> list[tuple[int, str]]:
    with eng.connect() as conn:
        rows = conn.execute(text("SELECT id, name FROM users WHERE name = '%s'" % name))  # noqa: UP031  # FINDING
        return [(int(r[0]), str(r[1])) for r in rows]
