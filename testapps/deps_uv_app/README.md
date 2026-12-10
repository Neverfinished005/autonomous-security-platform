# deps_uv_app: uv.lock fixture (Task 054)

A project with no code: `pyproject.toml` and the `uv.lock` that `uv lock` wrote for it (six in the
main dependencies, markupsafe in the `dev` group). autosp's tests convert the lock with
`uv export --frozen` in the uv image, with no network, and install the wheels it names.
