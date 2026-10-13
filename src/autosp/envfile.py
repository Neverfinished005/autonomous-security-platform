"""Load KEY=VALUE pairs from a .env file into os.environ at startup (stdlib only).

- Real environment variables always win: a key that is already set is never overridden.
- A missing file is fine and silent.
- A malformed line raises EnvFileError naming the line number, never the value.
- Values are never logged; only key names are, at debug level.

Location: AUTOSP_ENV_FILE if set, else `.env` in the repository root.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

log = logging.getLogger("autosp.envfile")
REPO_ROOT = Path(__file__).resolve().parents[2]
_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


class EnvFileError(ValueError):
    pass


def default_path() -> Path:
    override = os.environ.get("AUTOSP_ENV_FILE")
    return Path(override) if override else REPO_ROOT / ".env"


def _value(raw: str, lineno: int) -> str:
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        quote = raw[0]
        end = raw.find(quote, 1)
        if end == -1:
            raise EnvFileError(f".env line {lineno}: unterminated quoted value")
        rest = raw[end + 1 :].strip()
        if rest and not rest.startswith("#"):
            raise EnvFileError(f".env line {lineno}: unexpected text after quoted value")
        return raw[1:end]
    return raw.split(" #", 1)[0].strip()  # inline comment after whitespace


def parse(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _LINE.match(stripped)
        if not m:
            raise EnvFileError(f".env line {lineno}: malformed (expected KEY=VALUE)")
        values[m.group(1)] = _value(m.group(2), lineno)
    return values


def load(path: Path | None = None) -> list[str]:
    """Apply the file to os.environ without overriding. Returns the key names newly set."""
    path = path or default_path()
    if not path.is_file():
        return []
    applied: list[str] = []
    for key, value in parse(path.read_text("utf-8")).items():
        if key in os.environ:
            continue
        os.environ[key] = value
        applied.append(key)
    log.debug("loaded %d keys from %s: %s", len(applied), path.name, ", ".join(applied))
    return applied
