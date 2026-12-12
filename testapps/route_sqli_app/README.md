# route_sqli_app: deliberately vulnerable test target (Task 059)

DO NOT DEPLOY. `app/views.py::login` builds SQL from a form field (CWE-89) and `app/settings.py`
builds a query string at module level. It exists only for RED's traced-execution tests (D-050):
tests reach the view through `create_app()` routes, a worker thread, or not at all.
Standard library only; only ever run inside the autosp sandbox.
