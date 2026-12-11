import os
import tempfile
import unittest

from app.files import word_count


class WordCountTests(unittest.TestCase):
    def test_counts_words(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("one two three\n")
        try:
            self.assertEqual(word_count(f.name), 3)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
