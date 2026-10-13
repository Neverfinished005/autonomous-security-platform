# xss_app: deliberately vulnerable test target

DO NOT DEPLOY. `app/views.py::render_greeting` puts its input into HTML without escaping
(reflected XSS, CWE-79). It exists only as a reproduction/patching target for autosp and is only ever
executed inside the autosp sandbox (network `none`, read-only workspace).

- Standard library only.
- Functional tests: `python -m unittest discover -s tests -t .`
