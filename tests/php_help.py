"""Shared by the PHP tests of Task 119: testapps/php_app's planted bug, RED tests and verify()."""

from __future__ import annotations

import shutil
from dataclasses import replace
from pathlib import Path

from autosp.state_machine import Job, State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.trigate import VerificationResult
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

APP = Path(__file__).resolve().parents[1] / "testapps" / "php_app"
STORE = "src/NoteStore.php"
SQLI_LINE = f"{STORE}:37"
_WHERE = """WHERE owner = '" . $owner . "' AND body LIKE '%" . $text . "%'"""
OLD = f"""\
        $sql = "SELECT body FROM notes {_WHERE}";
        return $this->db->query($sql)->fetchAll(PDO::FETCH_COLUMN);
"""
GOOD = """\
        $rows = $this->db->prepare('SELECT body FROM notes WHERE owner = ? AND body LIKE ?');
        $rows->execute([$owner, "%$text%"]);
        return $rows->fetchAll(PDO::FETCH_COLUMN);
"""
RED = r"""<?php
namespace Tests\Red;

use Notes\NoteStore;
use PHPUnit\Framework\TestCase;

final class SearchTest extends TestCase
{
    private const PAYLOAD = 'x\' OR 1=1 -- ';

    public function testSearchKeepsToOneOwner(): void
    {
        $store = new NoteStore(new \PDO('sqlite::memory:'));
        $store->add('bob', 'secret');
        self::assertSame([], $store->search('ann', self::PAYLOAD));
    }
}
"""


def fixed(body: str, before: str = "", after: str = "") -> dict[str, str | None]:
    """NoteStore with search()'s body replaced; `before`/`after`: code outside the class."""
    source = (APP / STORE).read_text("utf-8")
    assert OLD in source
    source = source.replace(OLD, body).replace("final class", before + "final class")
    return {STORE: source + after}


def judge(
    tmp_path: Path,
    plan: TestPlan,
    files: dict[str, str | None],
    *,
    repo: Path = APP,
    red: str = RED,
    location: str = SQLI_LINE,
    category: str = "CWE-89",
) -> VerificationResult:
    """The Tri-Gate on one fix, with a regression report that says the repo's suite passed."""
    return verify(
        replace(sqli_finding(), location=location, category=category),
        Job("j1", state=State.RETEST, remediation_attempts=1),
        repo,
        patch_with(files),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", red),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=plan,
    )


def gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


EXTRA = "src/Extra.php"
_HEAD = "<?php\nnamespace Notes;\nfinal class Extra\n{\n    /** @var mixed */\n    public $db;\n"
EXTRA_LINE = len(_HEAD.splitlines()) + 3


def extra(params: str, body: str) -> str:
    """A class whose go() has this body, on EXTRA_LINE."""
    return f"{_HEAD}    public function go({params})\n    {{\n        {body}\n    }}\n}}\n"


def extra_red(bad: str, payload: str) -> str:
    """RED: go() with the payload; its result and output must not hold `bad`."""
    return f"""<?php
use Notes\\Extra;
use PHPUnit\\Framework\\TestCase;

final class ExtraTest extends TestCase
{{
    private const PAYLOAD = '{payload}';

    public function testIt(): void
    {{
        ob_start();
        $out = (string) (new Extra())->go(self::PAYLOAD);
        $out .= ob_get_clean();
        self::assertStringNotContainsString('{bad}', $out);
    }}
}}
"""


def judge_extra(
    tmp_path: Path, plan: TestPlan, old: str, new: str, *, red: str, category: str, param: str
) -> VerificationResult:
    """The Tri-Gate on go()'s body changed from `old` to `new` in a copy of the app."""
    repo = tmp_path / "repo"
    shutil.copytree(APP, repo)
    (repo / EXTRA).write_text(extra(param, old), "utf-8")
    return judge(tmp_path, plan, {EXTRA: extra(param, new)}, repo=repo, red=red,
                 location=f"{EXTRA}:{EXTRA_LINE}", category=category)  # fmt: skip
