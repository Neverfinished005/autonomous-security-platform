import sqlite3
import unittest

import markupsafe
from app.db import find_user, init_db
from app.render import user_row


class FindUserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        init_db(self.conn)

    def test_finds_existing_user(self) -> None:
        self.assertEqual(find_user(self.conn, "alice"), [(1, "alice")])

    def test_unknown_user_returns_nothing(self) -> None:
        self.assertEqual(find_user(self.conn, "mallory"), [])


class RenderTests(unittest.TestCase):
    def test_row_escapes_the_name(self) -> None:
        row = user_row(1, "<b>")
        self.assertIsInstance(row, markupsafe.Markup)
        self.assertEqual(str(row), "<li data-id=1>&lt;b&gt;</li>")


if __name__ == "__main__":
    unittest.main()
