# deps_sqli_app: deliberately vulnerable test target (Task 054)

DO NOT DEPLOY. The same intentional SQL injection (CWE-89) as `sqli_app`, in `app/db.py::find_user`.
Its suite also needs two third-party packages, pinned with hashes in `requirements.txt`:
markupsafe (compiled wheels) and six (pure Python). Without autosp's dependency step
(`dependencies = "auto"` or `--dependencies requirements.txt`) the render tests fail to import.
Only ever executed inside the autosp sandbox.

- Functional tests: `python -m unittest discover -s tests -t .` (run from this directory, with the
  requirements installed).
