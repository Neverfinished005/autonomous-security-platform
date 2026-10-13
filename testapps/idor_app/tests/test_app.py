import unittest

from app.records import get_record


class RecordTests(unittest.TestCase):
    def test_owner_reads_own_record(self) -> None:
        self.assertEqual(get_record("alice", 1), {"owner": "alice", "note": "alice-note"})
        self.assertEqual(get_record("bob", "2"), {"owner": "bob", "note": "bob-note"})

    def test_unknown_record_is_none(self) -> None:
        self.assertIsNone(get_record("alice", 404))


if __name__ == "__main__":
    unittest.main()
