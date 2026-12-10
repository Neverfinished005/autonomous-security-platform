import sqlite3
from collections.abc import Iterator

import pytest
from app.db import init_db


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    c = sqlite3.connect(":memory:")
    init_db(c)
    yield c
    c.close()
