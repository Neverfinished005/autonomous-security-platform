"""scripts/ci-watch.sh (used by push.sh): GREEN only when GitHub says the run passed."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Full path: on Windows a bare "bash" can resolve to WSL (System32 is searched before PATH).
BASH = shutil.which("bash") or "bash"

FAKE_GH = """\
#!/usr/bin/env bash
# Fake gh: answers from scripted files, one line per call. "ERR" means the API call failed.
dir="$(dirname "$0")"
next() {  # pop the first line of $dir/$1 (the last line repeats once the script runs out)
  local f="$dir/$1" line
  line="$(head -n 1 "$f")"
  if [ "$(wc -l < "$f")" -gt 1 ]; then tail -n +2 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; fi
  printf '%s' "$line"
}
case "$1 $2" in
  "run list") echo 4711 ;;
  "run view") if [ "${4:-}" = "--log-failed" ]; then cat "$dir/log" 2>/dev/null; exit 0; fi
              line="$(next view)"; [ "$line" = "ERR" ] && { echo "HTTP 504" >&2; exit 1; }
              echo "$line" ;;
  "run watch") [ "$(next watch)" = "ok" ] || { echo "HTTP 504" >&2; exit 1; } ;;
  *) exit 2 ;;
esac
"""


def watch(tmp_path: Path, watch_lines: list[str], view_lines: list[str]) -> tuple[int, str]:
    gh = tmp_path / "gh"
    gh.write_text(FAKE_GH, newline="\n")
    gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "watch").write_text("\n".join(watch_lines) + "\n", newline="\n")
    (tmp_path / "view").write_text("\n".join(view_lines) + "\n", newline="\n")
    env = {**os.environ, "GH": gh.as_posix(), "CI_WATCH_SLEEP": "0", "CI_WATCH_ATTEMPTS": "3"}
    proc = subprocess.run(
        [BASH, "scripts/ci-watch.sh", "a" * 40],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    return proc.returncode, proc.stderr


def test_api_timeout_while_watching_resumes_then_reports_green(tmp_path: Path) -> None:
    code, err = watch(tmp_path, ["504", "ok"], ["in_progress ", "completed success"])
    assert code == 0 and "CI GREEN" in err
    assert "resuming" in err  # the 504 was not taken as a result


def test_failed_run_is_red(tmp_path: Path) -> None:
    code, err = watch(tmp_path, ["ok"], ["completed failure"])
    assert code == 1 and "CI RED" in err and "GREEN" not in err


def test_red_run_prints_why_from_the_failed_log(tmp_path: Path) -> None:
    stamp = "verify\tRun bash scripts/verify.sh\t2026-12-23T07:01:41.1404780Z "
    (tmp_path / "log").write_text(
        stamp
        + "....F....\n"
        + stamp
        + "E       AssertionError: gate2 was inconclusive\n"
        + stamp
        + "FAILED tests/test_x.py::test_y - AssertionError: gate2 was inconclusive\n"
        + stamp
        + "1 failed, 9 passed in 3.2s\n",
        newline="\n",
    )
    code, err = watch(tmp_path, ["ok"], ["completed failure"])
    assert code == 1 and "why CI failed:" in err
    assert "FAILED tests/test_x.py::test_y - AssertionError" in err
    assert "E       AssertionError: gate2 was inconclusive" in err and "....F" not in err


def test_watch_success_is_never_trusted_alone(tmp_path: Path) -> None:
    code, err = watch(tmp_path, ["ok"], ["ERR", "completed cancelled"])
    assert code == 1 and "CI RED" in err and "GREEN" not in err


def test_unreadable_result_is_unknown_not_green(tmp_path: Path) -> None:
    code, err = watch(tmp_path, ["504"], ["ERR"])
    assert code == 1 and "UNKNOWN" in err and "GREEN for" not in err
