# poetry_upgrade_app: poetry.lock upgrade target (Task 061, D-052)

DO NOT DEPLOY. `poetry.lock` pins setuptools 65.5.0, an outdated version, inside the range
`>=65,<70.1` that `pyproject.toml` allows. The upper bound makes `poetry update setuptools --lock`
(poetry takes the newest version a range allows) land on 70.0.0 whatever setuptools releases
next. The lock was written by autosp's poetry image (`poetry lock` with `setuptools = "65.5.0"`,
then again with the range, which keeps the locked version). The test prints the setuptools version
it imported.
