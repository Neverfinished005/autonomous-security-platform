# uv_upgrade_py313_app: uv.lock upgrade on a newer Python (Task 061)

DO NOT DEPLOY. The same app as `uv_upgrade_app`, but `requires-python = ">=3.13"`. Two things
follow, and each caught a bug:
- `uv lock` needs an interpreter inside that range and never downloads one, so the re-lock must
  run in the uv image for the Python the tests use, not the default 3.11 one.
- Python 3.12+ images ship without setuptools, so the test imports it only when the repo's own
  wheels are installed: the unpatched baseline must get the original lock's wheels too.

The lock was written by autosp's 3.13 uv image (`uv lock --upgrade-package setuptools==69.5.1`).
setuptools 65.5.0, the other app's pin, can't be imported on Python 3.12+ (`pkgutil.ImpImporter`
is gone), so this lock starts at 69.5.1, still below the test advisory's fix (70.0.0).
