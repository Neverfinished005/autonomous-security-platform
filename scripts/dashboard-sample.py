"""Load the SAMPLE assessment (tests/dashboard_sample.py) for a local dashboard preview.

    uv run python scripts/dashboard-sample.py --tenant <new uuid>
    uv run python -m autosp dashboard --tenant <same uuid>

Needs AUTOSP_DATABASE_URL and a migrated database. It creates a new tenant, so it never touches an
existing one. Everything it writes is made up; do not run it against a production database.
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.dashboard_sample import seed  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--tenant", type=uuid.UUID, default=uuid.uuid4())
    args = p.parse_args()
    dsn = os.environ.get("AUTOSP_DATABASE_URL")
    if not dsn:
        print("AUTOSP_DATABASE_URL is not set", file=sys.stderr)
        return 2
    assessment = seed(dsn, args.tenant, name=f"Sample tenant {str(args.tenant)[:8]}")
    print(f"sample assessment {assessment} written for tenant {args.tenant}")
    print(f"next: uv run python -m autosp dashboard --tenant {args.tenant}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
