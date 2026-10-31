import sqlite3
import unittest

from app.db import find_coupon, find_order, find_user, init_db


class LookupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        init_db(self.conn)

    def test_finds_existing_user(self) -> None:
        self.assertEqual(find_user(self.conn, "alice"), [(1, "alice")])

    def test_finds_existing_order(self) -> None:
        self.assertEqual(find_order(self.conn, "sku-2"), [(2, "sku-2")])

    def test_finds_existing_coupon(self) -> None:
        self.assertEqual(find_coupon(self.conn, "SPRING"), [(1, "SPRING")])

    def test_unknown_values_return_nothing(self) -> None:
        self.assertEqual(find_user(self.conn, "mallory"), [])
        self.assertEqual(find_order(self.conn, "sku-9"), [])
        self.assertEqual(find_coupon(self.conn, "NOPE"), [])


if __name__ == "__main__":
    unittest.main()
