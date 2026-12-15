import unittest

from app.db import engine, find_user, init_db


class AppTest(unittest.TestCase):
    def test_finds_alice(self) -> None:
        eng = engine()
        init_db(eng)
        self.assertEqual([n for _, n in find_user(eng, "alice")], ["alice"])
        eng.dispose()

    def test_unknown_name(self) -> None:
        eng = engine()
        init_db(eng)
        self.assertEqual(find_user(eng, "carol"), [])
        eng.dispose()
