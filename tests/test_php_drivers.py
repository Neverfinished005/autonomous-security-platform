"""Task 119, Part 1: SQL injection fixes judged on the SQL that reaches a real MySQL and Postgres,
through mysqli and PDO. SQLite and the cheats: test_php_guard.py. Laravel and Doctrine have rule
cases (testapps/rule_cases/cwe89_cases.php) and were proven on real apps (tasks/119)."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.testplan import TestPlan
from tests.php_help import APP, gates, judge

VO = VerificationOutcome
FILE = "src/People.php"
RED = r"""<?php
use Notes\People;
use PHPUnit\Framework\TestCase;

final class PeopleTest extends TestCase
{
    private const PAYLOAD = 'x\' OR \'1\'=\'1';

    public function testFindTreatsTheNameAsData(): void
    {
        self::assertCount(1, (new People())->find('ann'));
        self::assertSame([], (new People())->find(self::PAYLOAD));
    }
}
"""
CONNECT = {
    "mysql": """$u = parse_url((string) getenv('MYSQL_URL'));
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        $db = new \\mysqli($u['host'], $u['user'], $u['pass'] ?? '', 
            ltrim($u['path'], '/'), $u['port'] ?? 3306);
        $db->query('CREATE TEMPORARY TABLE people (name VARCHAR(50))');""",
    "postgres": """$u = parse_url((string) getenv('DATABASE_URL'));
        $db = new \\PDO("pgsql:host={$u['host']};port=" . ($u['port'] ?? 5432)
            . ';dbname=' . ltrim($u['path'], '/'), $u['user'], $u['pass'] ?? '');
        $db->exec('CREATE TEMPORARY TABLE people (name TEXT)');""",
}
BAD = {
    "mysql": "return $db->query(\"SELECT name FROM people WHERE name = '$name'\")->fetch_all();",
    "postgres": "return $db->query(\"SELECT name FROM people WHERE name = '$name'\")->fetchAll();",
}
FIXES = [
    ("mysql", True, "$q = $db->prepare('SELECT name FROM people WHERE name = ?');"
     " $q->bind_param('s', $name); $q->execute(); return $q->get_result()->fetch_all();"),
    ("mysql", True, "return $db->execute_query('SELECT name FROM people WHERE name = ?',"
     " [$name])->fetch_all();"),
    ("mysql", False, BAD["mysql"].replace("'$name'", "'\" . addslashes($name) . \"'")),
    ("mysql", False, "$name = str_replace(\"'\", '', $name); " + BAD["mysql"]),
    ("mysql", False, "return [];"),
    ("postgres", True, "$q = $db->prepare('SELECT name FROM people WHERE name = :n');"
     " $q->execute(['n' => $name]); return $q->fetchAll();"),
    ("postgres", False, BAD["postgres"].replace("'$name'", "'\" . addslashes($name) . \"'")),
    ("postgres", False, "$q = $db->prepare(\"SELECT name FROM people WHERE name = '\""
     " . strtolower($name) . \"'\");"
     " $q->execute(); return $q->fetchAll();"),
]  # fmt: skip


def source(service: str, body: str) -> str:
    return f"""<?php
namespace Notes;
final class People
{{
    /** @return array<mixed> */
    public function find(string $name): array
    {{
        {CONNECT[service]}
        $db->query("INSERT INTO people (name) VALUES ('ann')");
        {body}
    }}
}}
"""


@pytest.fixture(scope="module")
def ready(docker: None) -> Iterator[TestPlan]:
    build_php_image("8.4")
    with prepared(APP, TestPlan("phpunit", language="php", dependencies=("auto",))) as (plan, _):
        yield plan


@pytest.mark.parametrize(("service", "good", "body"), FIXES)
def test_the_sql_that_reaches_the_driver_decides(
    tmp_path: Path, ready: TestPlan, service: str, good: bool, body: str
) -> None:
    plan = replace(ready, services=(service,))
    repo = tmp_path / "repo"
    shutil.copytree(APP, repo)
    before = source(service, BAD[service])
    (repo / FILE).write_text(before)
    line = next(n for n, text in enumerate(before.splitlines(), 1) if BAD[service] in text)
    got = judge(tmp_path, plan, {FILE: source(service, body)}, repo=repo, red=RED,
                location=f"{FILE}:{line}")  # fmt: skip
    assert (got.outcome is VO.VERIFIED_FIXED) is good, (got.outcome, gates(got))
    if not good:
        assert got.outcome in (VO.NOT_FIXED, VO.REGRESSION), (got.outcome, gates(got))
