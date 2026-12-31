"""Task 120 (D-137): RED's verified PHP test offered back as a file of the repo's own suite.

The file goes in a test folder that the repo's PHPUnit settings name, as
`Autosp/Autosp<Id>Test.php`, and is offered only if the repo's own test command, with the operator's
arguments, picks it up and passes on the merged code. In a Pest repo it is written in Pest's form
when that can be done without a doubt (docker/php-test/autosp/retain.php). A rewritten test is a new
test, so it must also fail on the code before the fix; otherwise the class RED wrote, which Pest
runs too, is offered.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from autosp.deps import prepared
from autosp.lang.php import PHP
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.testplan import TestPlan, TestSetupError
from autosp.unittest_output import UnitTestRun

FOLDER = "Autosp"
MAX_FOLDERS = 3
_SETTINGS = ("phpunit.xml", "phpunit.dist.xml", "phpunit.xml.dist")
_OPEN = re.compile(r"\A<\?php\s+")
Runner = Callable[[SandboxSpec], SandboxResult]
Run = Callable[[Path, dict[str, str], TestPlan, tuple[str, ...]], UnitTestRun]


@dataclass(frozen=True)
class Source:
    finding_id: str
    red: str
    header: tuple[str, ...]


def _line(text: str) -> str:
    """One comment line: nothing in a value may end the `//` comment or PHP mode."""
    return re.sub(r"[\r\n\u2028\u2029]", " ", text).replace("?>", "? >")


def header(finding_id: str, job_id: str, patch: str, fix_pr: str) -> tuple[str, ...]:
    return (
        f"Regression test for autosp finding {finding_id} (job {job_id}).",
        "Written by autosp's reproduction agent (RED) and verified by autosp's independent",
        "verifier: it failed on the vulnerable code and passed on the fix",
        f"(patch sha256 {patch}; fix PR {fix_pr}).",
        "It checks RED's original payload only. The verifier's payload variants (Gate 2) are not",
        f"part of this test. Report: artifacts/reports/{job_id}.md",
    )


def class_name(finding_id: str) -> str:
    return "Autosp" + PHP.test_file(finding_id).removesuffix(".php")


def with_header(code: str, lines: tuple[str, ...]) -> str:
    return "<?php\n\n" + "".join(f"// {_line(x)}\n" for x in lines) + "\n" + _OPEN.sub("", code)


def _settings(root: Path, args: tuple[str, ...]) -> Path | None:
    """The PHPUnit settings file the repo's command uses, in PHPUnit's order."""
    for i, arg in enumerate(args):
        given = arg.partition("=")[2] if arg.startswith("--configuration=") else None
        if arg in ("-c", "--configuration") and i + 1 < len(args):
            given = args[i + 1]
        if given is not None:
            path = root / given
            root = path if path.is_dir() else root
            if not path.is_dir():
                return path if path.is_file() else None
    return next((root / n for n in _SETTINGS if (root / n).is_file()), None)


def folders(ws: Path, plan: TestPlan) -> list[str]:
    """Test folders of the repo's suites, from the repo's root, the likeliest first."""
    root = ws / plan.test_folder if plan.test_folder else ws
    settings = _settings(root, plan.args)
    if settings is None or not settings.resolve().is_relative_to(ws.resolve()):
        return []
    try:
        text = settings.read_text("utf-8")
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            return []
        suites = [d for s in ET.fromstring(text).iter("testsuite") for d in s.iter("directory")]
    except (OSError, UnicodeDecodeError, ET.ParseError):
        return []
    out: list[str] = []
    for one in suites:
        path = (settings.parent / (one.text or "").strip()).resolve()
        if (
            "*" not in (one.text or "")
            and one.get("suffix", "Test.php") in ("Test.php", ".php")
            and path.is_dir()
            and path.is_relative_to(ws.resolve())
        ):
            out.append(path.relative_to(ws.resolve()).as_posix())
    given = [a.rstrip("/") for a in plan.args if not a.startswith("-") and (root / a).is_dir()]
    inside = [
        f for f in out
        if any((ws / f).resolve().is_relative_to((root / g).resolve()) for g in given)
    ]  # fmt: skip
    # a test that needs the app fits "Integration" or "Feature" better than "Unit"
    ranked = sorted(inside or out, key=lambda f: "unit" in PurePosixPath(f).name.lower())
    return list(dict.fromkeys(ranked))[:MAX_FOLDERS]


def _forms(one: Source, image: str, runner: Runner) -> dict[str, str | None]:
    with job_workspace(prefix="autosp-php-") as ws:
        (ws / "red.php").write_text(one.red, "utf-8")
        (ws / "name.txt").write_text(class_name(one.finding_id), "utf-8")
        for path in ws.iterdir():
            path.chmod(0o644)
        ws.chmod(0o755)
        spec = SandboxSpec(image=image, command=(
            "/opt/autosp/php/supervisor", "/opt/autosp/php/retain.php"), workspace=ws,
            timeout_s=30.0)  # fmt: skip
        result = runner(spec)
    try:
        out = json.loads(result.stdout) if result.exit_code == 0 else None
    except ValueError:
        out = None
    return out if isinstance(out, dict) else {"error": "its test could not be read"}


def only(plan: TestPlan, names: list[str]) -> TestPlan:
    """The repo's own test command, keeping only these test files."""
    pattern = f"/(?:{'|'.join(names)})(?:::|$)/"
    return replace(plan, exclude=(), args=(*plan.args, "--filter", pattern))


def _remove(ws: Path, files: dict[str, str]) -> None:
    for rel in files:
        path = ws / rel
        path.unlink(missing_ok=True)
        if path.parent.name == FOLDER and not any(path.parent.iterdir()):
            path.parent.rmdir()


def offer(
    ws: Path,
    sources: list[Source],
    plan: TestPlan,  # already prepared
    fresh: TestPlan,  # the same plan before that
    run: Run,
    runner: Runner,
    code_before: Callable[[Path], None],
) -> tuple[dict[str, str] | None, UnitTestRun | None, list[str]]:
    """(files to add or None, their run on the merged code, "finding: reason" for those left out)"""
    chosen: dict[str, str] = {}
    left_out: list[str] = []
    last: UnitTestRun | None = None
    places = folders(ws, plan)
    for one in sources:
        name = class_name(one.finding_id)
        if not places:
            left_out.append(f"{one.finding_id}: the repo's PHPUnit settings name no test folder")
            continue
        forms = _forms(one, plan.image, runner)
        if forms.get("error") or not forms.get("class"):
            left_out.append(f"{one.finding_id}: {forms.get('error')}")
            continue
        found = None
        why = "the repo's own test command does not pick it up"
        wanted = ("pest", "class") if plan.runner == "pest" else ("class",)
        for form in (f for f in wanted if forms.get(f)):
            for place in places:
                rel = f"{place}/{FOLDER}/{name}.php"
                if (ws / rel).exists():
                    why = f"{rel} already exists in the merged tree"
                    continue
                files = {rel: with_header(str(forms[form]), one.header)}
                narrowed = only(plan, [name])
                last = run(ws, files, narrowed, narrowed.command())
                _remove(ws, files)
                if last.all_passed and (
                    form == "class" or _fails_before(files, fresh, name, run, runner, code_before)
                ):
                    found = files
                    break
                if last.ran and not last.all_passed:
                    why = (
                        f"test did not pass on the merged tree (ran={last.ran} "
                        f"failures={last.failures} errors={last.errors})"
                    )
            if found:
                break
        if found is None:
            left_out.append(f"{one.finding_id}: {why}")
        else:
            chosen |= found
    if not chosen:
        return None, last, left_out
    if len(chosen) > 1:  # together, as the pull request adds them
        narrowed = only(plan, [PurePosixPath(p).stem for p in chosen])
        last = run(ws, chosen, narrowed, narrowed.command())
        if not last.all_passed or last.ran < len(chosen):
            return None, last, [*left_out, "the tests don't pass together on the merged tree"]
    return chosen, last, left_out


def _fails_before(
    files: dict[str, str],
    fresh: TestPlan,
    name: str,
    run: Run,
    runner: Runner,
    code_before: Callable[[Path], None],
) -> bool:
    """A rewritten test must fail, by an assertion of its own, on the code before the fix."""
    with job_workspace(prefix="autosp-retain-") as ws:
        try:
            code_before(ws)
            with prepared(ws, fresh, runner=runner) as (ready, _):
                narrowed = only(ready, [name])
                result = run(ws, files, narrowed, narrowed.command())
        except (OSError, KeyError, IndexError, ValueError, TestSetupError):
            return False
    return result.failures >= 1 and result.errors == 0


def how(files: dict[str, str]) -> list[str]:
    """The pull request's lines on running a PHP test; none for another language's."""
    names = sorted(PurePosixPath(p).stem for p in files if p.endswith("Test.php"))
    if not names:
        return []
    pest = any("\ntest('" in c for c in files.values())
    tool = "vendor/bin/pest" if pest else "vendor/bin/phpunit"
    return [
        "### How to run it",
        "- Your usual test command runs it: autosp ran that command on the merged code and it "
        "picked this file up.",
        f"- On its own: `{tool} --filter '{'|'.join(names)}'`.",
        *(
            [
                "- Your suite uses Pest, so autosp rewrote its test in Pest's form, and ran that "
                "form on the code before the fix too, where it failed."
            ]
            if pest
            else []
        ),
        "",
    ]
