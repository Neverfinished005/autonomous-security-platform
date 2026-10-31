# sqli_group_app: deliberately vulnerable test target

DO NOT DEPLOY. This app contains intentional SQL injection (CWE-89). One helper,
`app/db.py::lookup`, builds three queries by string concatenation, so three scanner findings share
one root cause. It exists only as a grouping target for autosp (Task 046) and is only ever executed
inside the autosp sandbox (network `none`, read-only workspace).

- Standard library only (sqlite3); no third-party dependencies.
- Functional tests: `python -m unittest discover -s tests -t .` (run from this directory).
