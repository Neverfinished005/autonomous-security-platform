import unittest

from app.db import connect, find_user, init_db


class AppTest(unittest.TestCase):
    def test_finds_alice(self) -> None:
        with connect() as conn:
            init_db(conn)
            self.assertEqual([n for _, n in find_user(conn, "alice")], ["alice"])

    def test_unknown_name(self) -> None:
        with connect() as conn:
            init_db(conn)
            self.assertEqual(find_user(conn, "carol"), [])
