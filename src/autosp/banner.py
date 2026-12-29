"""Start-up banner: a shield of green hex with a padlock cut out, beside a panel of run facts.

Matrix-style: the shield is made of hex digits (the sha256 hashes autosp writes to its audit
log), with code rain falling around it. On a terminal the rain decodes into the shield for about
a second, then the panel shows.

Shown by `run`, `scan` and `doctor` only when stdout is a terminal, so logs, pipes and tests never
see it. AUTOSP_NO_BANNER=1 turns it off; AUTOSP_BANNER_STATIC=1 skips the animation; NO_COLOR
(no-color.org) keeps it without colour or animation.

Every value in the panel is read from the code, config or environment at start-up (version,
commit, provider, rule count, OSV database age); the Proof and Sandbox rows restate rules the code
enforces (verifier/trigate.py, state_machine.py, sandbox/docker_runner.py). It never claims a
result, a score or coverage. A terminal that can't print the box characters gets plain ASCII.
"""

from __future__ import annotations

import getpass
import os
import random
import subprocess
import sys
import time
from datetime import UTC, date, datetime
from importlib import metadata
from pathlib import Path
from typing import TextIO

# x = shield (dark green hex), L = padlock (bright hex), k = keyhole (empty), . = code rain.
MASK: tuple[str, ...] = (
    ".......xxxxxxxxxxxxxxxxxxxx.......",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "xxxxxxxxxxxxLLLLLLLLLLxxxxxxxxxxxx",
    "xxxxxxxxxxxLLLxxxxxxLLLxxxxxxxxxxx",
    "xxxxxxxxxxLLLxxxxxxxxLLLxxxxxxxxxx",
    "xxxxxxxxxxLLLLLLLLLLLLLLxxxxxxxxxx",
    ".xxxxxxxxxLLLLLLLLLLLLLLxxxxxxxxx.",
    "..xxxxxxxxLLLLLLkkLLLLLLxxxxxxxx..",
    "...xxxxxxxLLLLLLkkLLLLLLxxxxxxx...",
    ".....xxxxxLLLLLLLLLLLLLLxxxxx.....",
    "......xxxxLLLLLLLLLLLLLLxxxx......",
    "........xxxxxxxxxxxxxxxxxx........",
    "...........xxxxxxxxxxxx...........",
    ".............xxxxxxxx.............",
    "................xx................",
)
WORDMARK = "N E X A R I S E"
HEX = "0123456789abcdef"
RAIN = HEX + "01<>/\\{}[]=+*#$%"
SHIELD_GREENS = (22, 28, 28, 28, 34, 34)
LOCK_GREENS = (40, 46, 46, 46, 82)  # background of the solid, glowing padlock
SHIMMER = (40, 46)
RAIN_TAIL = (22, 22, 28, 34)
RAIN_HEAD = 157
STAGES = (("scan", 46), ("reproduce", 82), ("patch", 118), ("verify", 154), ("human merge", 194))

RESET = "\033[0m"
BOLD = "\033[1m"
VALUE = 255
LABEL = 46
TITLE = 120
FRAME = 28
MUTED = 65
WARN = 221
RED = 203
BOX_WIDTH = 46
GUTTER = 4
FRAMES = 16
FRAME_SECONDS = 0.055
ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = Path(__file__).resolve().parent / "verifier" / "rules"
ASCII = str.maketrans(
    {"┌": "+", "┐": "+", "└": "+", "┘": "+", "─": "-", "├": "|", "●": "*", "■": "#", "·": "."}
)


def enabled(stream: TextIO) -> bool:
    if os.environ.get("AUTOSP_NO_BANNER", "").strip() not in ("", "0"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _fg(code: int, text: str, colour: bool, bold: bool = False) -> str:
    if not colour or not text:
        return text
    return f"{BOLD if bold else ''}\033[38;5;{code}m{text}{RESET}"


def _version() -> str:
    try:
        return metadata.version("autosp")
    except metadata.PackageNotFoundError:
        return "unknown"


def _commit() -> str:
    try:
        out = subprocess.run(
            ("git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return out.stdout.strip() or "unknown"


def _user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "there"


def _model() -> tuple[str, int]:
    provider = os.environ.get("MODEL_PROVIDER", "").strip()
    if not provider:
        return "not set", RED
    name = os.environ.get(f"{provider.upper()}_MODEL") or os.environ.get("MODEL_NAME") or ""
    label = name if name.startswith(provider) else f"{provider} {name}".strip()
    if provider in ("gemini", "openrouter"):
        return f"{label} · dev model (test apps only)", WARN
    return label, VALUE


def _rules() -> str:
    count = len(list(RULES_DIR.glob("*.yml"))) if RULES_DIR.is_dir() else 0
    return f"{count} autosp rules (Python)"


def _osv(colour: bool) -> str:
    """OSV database freshness as a bar: full when just downloaded, empty at the configured limit."""
    try:
        from autosp.verifier.osv_rescan import db_status, load_osv

        cfg = load_osv()
        downloaded, error = db_status(cfg)
    except (OSError, ValueError, KeyError):
        return _fg(RED, "status unavailable", colour)
    if downloaded is None:
        return _fg(RED, "missing (run scripts/update-osv-db.sh)", colour)
    age = (datetime.now(UTC) - datetime.fromisoformat(downloaded)).total_seconds() / 86400
    filled = round(max(0.0, 1 - age / cfg.max_db_age_days) * 10)
    tone = LABEL if not error else RED
    bar = _fg(tone, "■" * filled, colour) + _fg(FRAME, "·" * (10 - filled), colour)
    note = "fresh" if not error else "refresh needed"
    return f"[{bar}] {age:.0f}d old · {_fg(tone, note, colour)}"


def _box(title: str, rows: list[tuple[str, str]], colour: bool) -> list[str]:
    side = BOX_WIDTH - len(title) - 4
    left, right = "┌" + "─" * (side // 2), "─" * (side - side // 2) + "┐"
    out = [
        _fg(FRAME, left, colour)
        + _fg(TITLE, f" {title} ", colour, bold=True)
        + _fg(FRAME, right, colour)
    ]
    for label, value in rows:
        out.append(
            _fg(FRAME, "├─ ", colour) + _fg(LABEL, label.ljust(9), colour, bold=True) + value
        )
    out.append(_fg(FRAME, "└" + "─" * (BOX_WIDTH - 2) + "┘", colour))
    return out


def panel(
    command: str,
    target: str | None,
    session: str | None,
    classes: str | None,
    colour: bool,
) -> list[str]:
    model, tone = _model()
    lines = [
        _fg(MUTED, "wake up, ", colour)
        + _fg(LABEL, _user(), colour, bold=True)
        + _fg(MUTED, "  ·  ", colour)
        + _fg(VALUE, "autosp", colour, bold=True)
        + "  "
        + _fg(MUTED, "verified security fixes", colour),
        "",
    ]
    lines += _box(
        "Engine",
        [
            ("AUTOSP", f"{_version()} · commit {_commit()}"),
            ("COMMAND", command),
            ("MODEL", _fg(tone, model, colour)),
            ("SANDBOX", "no network · non-root · read-only"),
        ],
        colour,
    )
    if target:
        rows = [("REPO", target)]
        if session:
            rows.append(("RUN", session))
        if classes:
            rows.append(("CLASSES", classes))
        lines += _box("Target", rows, colour)
    lines += _box("Scanners", [("SEMGREP", _rules()), ("OSV DB", _osv(colour))], colour)
    lines += _box(
        "Proof",
        [
            ("GATE 1", "the original exploit must now fail"),
            ("GATE 2", "attack variants must fail too"),
            ("GATE 3", "tests pass · re-scan drops the finding"),
            ("MERGE", _fg(WARN, "a human approves, never autosp", colour)),
        ],
        colour,
    )
    lines += [
        "",
        _fg(
            MUTED, f"{date.today().isoformat()}  ·  every step is hashed into the audit log", colour
        ),
        "  ".join(_fg(code, "●", colour) + " " + name for name, code in STAGES),
    ]
    return lines


class _Rain:
    """Code-rain streaks in the cells outside the shield; one streak per chosen column."""

    def __init__(self, rng: random.Random) -> None:
        height, width = len(MASK), len(MASK[0])
        self.rng = rng
        self.streaks = [
            (col, rng.randrange(-height, height), rng.randrange(3, 7))
            for col in range(width)
            if rng.random() < 0.45
        ]

    def cell(self, row: int, col: int, step: int) -> tuple[str, int] | None:
        for c, head, length in self.streaks:
            if c != col:
                continue
            dist = (head + step) % (len(MASK) + length) - row
            if dist == 0:
                return self.rng.choice(RAIN), RAIN_HEAD
            if 0 < dist <= length:
                return self.rng.choice(RAIN), RAIN_TAIL[min(dist, len(RAIN_TAIL)) - 1]
        return None


def art(
    rng: random.Random, colour: bool, step: int = FRAMES, rain: _Rain | None = None
) -> list[str]:
    """The mark at one animation step: rows above `reveal` are decoded, the rest still flicker."""
    rain = rain or _Rain(rng)
    reveal = round(len(MASK) * min(step, FRAMES) / FRAMES)
    rows = []
    for r, mask_row in enumerate(MASK):
        out = []
        for c, cell in enumerate(mask_row):
            if cell == "L" and not colour:
                out.append(" ")  # plain text: the padlock reads as a cut-out
            elif cell in "xL":
                if r >= reveal:
                    out.append(_fg(rng.choice(RAIN_TAIL), rng.choice(RAIN), colour))
                elif cell == "L":
                    bg = rng.choice(LOCK_GREENS)
                    out.append(f"\033[48;5;{bg}m\033[38;5;22m{rng.choice(HEX)}{RESET}")
                else:
                    tone = rng.choice(SHIELD_GREENS) if rng.random() > 0.06 else rng.choice(SHIMMER)
                    out.append(_fg(tone, rng.choice(HEX), colour, bold=tone in SHIMMER))
            elif cell == "k" or not colour:
                out.append(" ")
            else:
                drop = rain.cell(r, c, step)
                out.append(_fg(drop[1], drop[0], colour) if drop else " ")
        rows.append("".join(out))
    pad = (len(MASK[0]) - len(WORDMARK)) // 2
    rows += ["", " " * pad + _fg(LABEL, WORDMARK, colour, bold=True)]
    return rows


def _compose(left: list[str], right: list[str]) -> list[str]:
    width = len(MASK[0]) + GUTTER
    top = 1
    lines = []
    for i in range(max(len(left) + top, len(right))):
        j = i - top
        a = left[j] if 0 <= j < len(left) else ""
        visible = len(MASK[0]) if a and j < len(MASK) else len(_strip(a))
        lines.append((a + " " * (width - visible) + (right[i] if i < len(right) else "")).rstrip())
    return lines


def _strip(text: str) -> str:
    out, skip = [], False
    for ch in text:
        if ch == "\033":
            skip = True
        elif skip and ch == "m":
            skip = False
        elif not skip:
            out.append(ch)
    return "".join(out)


def render(
    command: str,
    target: str | None = None,
    session: str | None = None,
    classes: str | None = None,
    *,
    colour: bool = True,
    seed: int | None = None,
) -> str:
    rng = random.Random(seed)
    right = panel(command, target, session, classes, colour)
    return "\n".join(_compose(art(rng, colour), right)) + "\n"


def _enable_windows_ansi() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # mypy skips this off Windows (platform check above)
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except (OSError, AttributeError):
        pass


def _encodable(text: str, out: TextIO) -> bool:
    try:
        text.encode(getattr(out, "encoding", None) or "utf-8")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def show(
    command: str,
    target: str | None = None,
    session: str | None = None,
    classes: str | None = None,
    stream: TextIO | None = None,
) -> None:
    out = stream or sys.stdout
    if not enabled(out):
        return
    colour = not os.environ.get("NO_COLOR")
    animate = colour and os.environ.get("AUTOSP_BANNER_STATIC", "").strip() in ("", "0")
    if colour:
        _enable_windows_ansi()
    rng = random.Random()
    right = panel(command, target, session, classes, colour)
    final = "\n".join(_compose(art(rng, colour), right)) + "\n"
    if not _encodable(final, out):
        out.write(final.translate(ASCII) + "\n")
        out.flush()
        return
    if animate:
        rain = _Rain(rng)
        height = len(_compose(art(rng, colour, 0, rain), right))
        out.write("\033[?25l")
        try:
            for step in range(FRAMES):
                out.write("\n".join(_compose(art(rng, colour, step, rain), right)) + "\n")
                out.write(f"\033[{height}A")
                out.flush()
                time.sleep(FRAME_SECONDS)
        finally:
            out.write("\033[?25h")
    out.write(final + "\n")
    out.flush()
