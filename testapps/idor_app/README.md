# idor_app: deliberately vulnerable test target

DO NOT DEPLOY. `app/records.py::get_record` returns any record by id without checking that the
requesting user owns it (IDOR, CWE-639). Three users, one record each. Test target for autosp only,
executed inside the sandbox (network `none`, read-only workspace).

- Standard library only.
- Functional tests: `python -m unittest discover -s tests -t .`
