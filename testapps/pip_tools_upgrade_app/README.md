# pip_tools_upgrade_app: requirements.txt upgrade target for pip-tools (Task 061, D-052)

DO NOT DEPLOY. `requirements.txt` pins setuptools 65.5.0, an outdated version, inside the range
`>=65,<70.1` that `requirements.in` allows, and six 1.17.0, which the upgrade must leave as it is.
It was written by autosp's pip-tools image (`pip-compile --allow-unsafe --generate-hashes
requirements.in`, setuptools first pinned at 65.5.0). The test prints the setuptools version it
imported.
