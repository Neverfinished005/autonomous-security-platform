# pytest_sqli_app: deliberately vulnerable test target (Task 053)

DO NOT DEPLOY. The same intentional SQL injection (CWE-89) as `sqli_app`, in `app/db.py::find_user`,
with a pytest-style suite: plain `def test_` functions and a `conn` fixture in `tests/conftest.py`.
`requires-python = ">=3.10,<3.14"` makes autosp pick Python 3.13, and `[tool.pytest.ini_options]`
makes `test_runner = "auto"` pick pytest. Only ever executed inside the autosp sandbox.

- Standard library only (sqlite3); pytest comes from the autosp test image.
- Functional tests: `python -m pytest` (run from this directory).
