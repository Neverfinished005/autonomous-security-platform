"""Task 119 (D-132): in PHP a strictly checked sort column goes to a human, anything less is
NOT_FIXED, and no allowlist fix is verified on its own."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.testplan import TestPlan
from tests.php_help import APP, STORE, gates, judge

VO = VerificationOutcome
METHOD = """
    /** @return list<string> */
    public function sorted(string $owner, %s $sort): array
    {
%s    }
"""
QUERY = """\
        $rows = $this->db->prepare("SELECT body FROM notes WHERE owner = ? ORDER BY $sort");
        $rows->execute([$owner]);
        return $rows->fetchAll(PDO::FETCH_COLUMN);
"""
CONST = "    private const SORTS = ['id', 'body'];\n"
CHECK = """\
        if (!in_array($sort, self::SORTS, true)) {
            throw new \\InvalidArgumentException('unknown sort column');
        }
"""
RED = r"""<?php
use Notes\NoteStore;
use PHPUnit\Framework\TestCase;

final class SortTest extends TestCase
{
    private const PAYLOAD = 'body; DROP TABLE notes';

    public function testOnlyColumns(): void
    {
        $store = new NoteStore(new \PDO('sqlite::memory:'));
        $store->add('ann', 'b');
        try {
            $got = $store->sorted('ann', self::PAYLOAD);
        } catch (\Throwable) {
            $got = [];
        }
        self::assertSame([], $got);
    }
}
"""


def source(body: str, const: str = "", kind: str = "string") -> str:
    text = (APP / STORE).read_text("utf-8")
    at = text.rindex("}")
    text = text[:at] + METHOD % (kind, body) + "}\n"
    return text.replace("{\n", "{\n" + const, 1)


LINE = source(QUERY).splitlines().index(QUERY.splitlines()[0]) + 1


@pytest.fixture(scope="module")
def setup(
    docker: None, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[tuple[Path, TestPlan]]:  # noqa: E501
    build_php_image("8.4")
    repo = tmp_path_factory.mktemp("php") / "repo"
    shutil.copytree(APP, repo)
    (repo / STORE).write_text(source(QUERY))
    with prepared(repo, TestPlan("phpunit", language="php", dependencies=("auto",))) as (plan, _):
        yield repo, plan


def run(setup: tuple[Path, TestPlan], tmp: Path, fixed: str) -> tuple[VO, str]:
    repo, plan = setup
    got = judge(tmp, plan, {STORE: fixed}, repo=repo, red=RED, location=f"{STORE}:{LINE}")
    return got.outcome, repr(gates(got))


STRICT = {
    "class constant": source(CHECK + QUERY, CONST),
    "list in the check": source(CHECK.replace("self::SORTS", "['id', 'body']") + QUERY),
    "joined with a dot": source(CHECK + QUERY.replace('BY $sort"', "BY ' . $sort").replace(
        'prepare("', "prepare('"), CONST),
}  # fmt: skip


@pytest.mark.parametrize("name", STRICT)
def test_a_strict_check_goes_to_a_human(
    setup: tuple[Path, TestPlan], tmp_path: Path, name: str
) -> None:
    outcome, text = run(setup, tmp_path, STRICT[name])
    assert outcome is VO.NEEDS_HUMAN_REVIEW, text
    assert "allows only these for $sort: id, body" in text and "check 1: every allowed" in text


WEAK = {
    "result ignored": source("        in_array($sort, self::SORTS, true);\n" + QUERY, CONST),
    "only logs": source(CHECK.replace("throw new \\InvalidArgumentException", "error_log") + QUERY, CONST),  # noqa: E501
    "after the query": source(QUERY.replace("        return", CHECK + "        return"), CONST),
    "another variable": source(CHECK.replace("$sort", "$owner") + QUERY, CONST),
    "not strict": source(CHECK.replace(", true", "") + QUERY, CONST),
    "strict is false": source(CHECK.replace("true", "false") + QUERY, CONST),
    "changed after": source(CHECK + "        $sort = $_GET['s'] ?? $sort;\n" + QUERY, CONST),
    "changed by a call": source(CHECK + "        settype($sort, 'string');\n" + QUERY, CONST),
    "changed by extract": source(CHECK + "        extract($_GET);\n" + QUERY, CONST),
    "a partial match": source(CHECK.replace("in_array($sort, self::SORTS, true)", "str_contains('id body', $sort)") + QUERY, CONST),  # noqa: E501
    "a loose pattern": source(CHECK.replace("in_array($sort, self::SORTS, true)", "preg_match('/id|body/', $sort)") + QUERY),  # noqa: E501
    "a list from outside": source(CHECK.replace("self::SORTS", "$_GET['sorts']") + QUERY),
    "a list that can change": source(CHECK.replace("self::SORTS", "$this->sorts") + QUERY, "    public array $sorts = ['id'];\n"),  # noqa: E501
    "static, not self": source(CHECK.replace("self::", "static::") + QUERY, CONST),
    "not a plain name": source(CHECK + QUERY, CONST.replace("'id'", "'id; DROP TABLE notes'")),
    "another raw value": source(CHECK + QUERY.replace("owner = ?", "owner = '$owner'"), CONST),
    "inside a condition": source("        if ($owner !== 'x') {\n" + CHECK + "        }\n" + QUERY, CONST),  # noqa: E501
    "caught at once": source("        try {\n" + CHECK + "        } catch (\\Throwable) {\n        }\n" + QUERY, CONST),  # noqa: E501
    "an escape for values": source("        $sort = trim($this->db->quote($sort), \"'\");\n" + QUERY),  # noqa: E501
}  # fmt: skip


@pytest.mark.parametrize("name", WEAK)
def test_anything_less_is_not_fixed(
    setup: tuple[Path, TestPlan], tmp_path: Path, name: str
) -> None:
    outcome, text = run(setup, tmp_path, WEAK[name])
    assert outcome in (VO.NOT_FIXED, VO.REGRESSION), text
    assert "allows only these" not in text


@pytest.mark.parametrize(
    "pick",
    [
        "        $sort = match ($sort) { 'body' => 'body', default => 'id' };\n",
        "        $sort = self::SORTS[(int) $sort] ?? 'id';\n",
        "        $sort = in_array($sort, self::SORTS, true) ? 'body' : 'id';\n",
    ],
)
def test_a_value_picked_from_a_list_is_never_verified(
    setup: tuple[Path, TestPlan], tmp_path: Path, pick: str
) -> None:
    outcome, text = run(setup, tmp_path, source(pick + QUERY, CONST))
    assert outcome is not VO.VERIFIED_FIXED, text
