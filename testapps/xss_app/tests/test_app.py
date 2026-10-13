import unittest

from app.views import render_greeting, render_page


class GreetingTests(unittest.TestCase):
    def test_greets_by_name(self) -> None:
        self.assertEqual(render_greeting("alice"), "<p>Hello alice</p>")

    def test_page_wraps_greeting(self) -> None:
        self.assertIn("<p>Hello bob</p>", render_page("bob"))


if __name__ == "__main__":
    unittest.main()
