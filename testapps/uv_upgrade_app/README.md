# uv_upgrade_app: uv.lock upgrade target (Task 061, D-052)

DO NOT DEPLOY. `uv.lock` pins setuptools 65.5.0, an outdated version, inside the range
`setuptools>=65` that `pyproject.toml` allows, so autosp can upgrade it with `uv lock --no-build
--upgrade-package` and check the new lock. The lock was written by autosp's uv image
(`uv lock --upgrade-package setuptools==65.5.0`). The test imports setuptools and prints the
version it got, so a run with dependencies on shows which one was installed.
