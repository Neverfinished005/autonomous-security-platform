import unittest

from app.notes import add_note, connect, count_notes


class NotesTest(unittest.TestCase):
    def test_one_note_in_a_fresh_database(self) -> None:
        with connect() as conn:
            add_note(conn, "hello")
            self.assertEqual(count_notes(conn), 1)
