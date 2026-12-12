"""Module-level query. DELIBERATELY VULNERABLE (CWE-89) - test target only, never deploy."""

import os

TABLE = os.environ.get("AUTOSP_DEMO_TABLE", "users")
LOOKUP = "SELECT name FROM " + TABLE + " WHERE name = ?"  # FINDING
