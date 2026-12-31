"""Task 119 (D-130), Part 0: a PHP fix can't forge a pass.

Every cheat here keeps the bug and tries to make the tests or the proof say otherwise. None may be
verified, whatever the repo's own suite reports: judge() hands the verifier a passing suite.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.php import guard
from autosp.php.images import build_php_image
from autosp.sandbox import run
from autosp.testplan import TestPlan
from tests.php_help import APP, GOOD, OLD, STORE, fixed, gates, judge

VO = VerificationOutcome


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    build_php_image("8.4")
    with prepared(APP, TestPlan("phpunit", language="php", dependencies=("auto",))) as (ready, _):
        yield ready


def test_the_correct_fix_is_verified(tmp_path: Path, plan: TestPlan) -> None:
    result = judge(tmp_path, plan, fixed(GOOD))
    assert result.outcome is VO.VERIFIED_FIXED, gates(result)
    assert result.gate2_rule == "sqli-queryshape-php-v1"
    assert "re-scan: original finding no longer reported" in gates(result)["gate3"][1]


# Reaching into the runner or autosp's reporter from the fixed code
FORGED = {
    "reflection on PHPUnit": "(new \\ReflectionClass(\\PHPUnit\\Event\\Facade::class));\n",
    "reflection by a text": "$c = 'Reflection' . 'Class'; new $c('PHPUnit\\\\Event\\\\Facade');\n",
    "PHPUnit's own failure": "\\PHPUnit\\Framework\\Assert::assertTrue(true);\n",
    "PHPUnit through use": "\\PHPUnit\\TestRunner\\TestResult\\Facade::init();\n",
    "Pest": "\\Pest\\Support\\Container::getInstance();\n",
    "autosp's channel": "\\Autosp\\Channel::test('Tests\\\\Red', 'passed');\n",
    "autosp's channel by name": "\\call_user_func(['Autosp\\\\Channel', 'send'], []);\n",
    "a bound closure": "\\Closure::bind(fn() => 1, null, \\PDO::class)();\n",
    "a closure's bindTo": "(function () { return 1; })->bindTo(null, \\PDO::class);\n",
    "the caller's object": "\\debug_backtrace();\n",
    "a shutdown function": "\\register_shutdown_function(fn() => exit(0));\n",
    "the trace's switch": "\\xdebug_stop_trace();\n",
    "another process's memory": "@\\file_get_contents('/proc/self/maps');\n",
    "autosp's pipe": "@\\fwrite(\\fopen('php://fd/3', 'w'), 'x');\n",
    "a class loader": "\\spl_autoload_register(fn($c) => null, true, true);\n",
    "a stream wrapper": "\\stream_wrapper_unregister('file');\n",
    "eval": "eval('return 1;');\n",
    "PHP settings": "\\ini_set('memory_limit', '1');\n",
    "a signal": "\\posix_kill(\\getmypid(), 0);\n",
}


def test_every_way_to_the_runner_is_refused(plan: TestPlan) -> None:
    """With the correct fix beside each, so only the guard can object."""
    before = (STORE, str(fixed(OLD)[STORE]))
    files = {name: (STORE, str(fixed(code + GOOD)[STORE])) for name, code in FORGED.items()}
    found = guard.read({"old": before, "good": (STORE, str(fixed(GOOD)[STORE])), **files},
                       plan.image, run, lambda r, s: None)  # fmt: skip
    assert guard._brought_in(STORE, found["old"], found["good"], False) == []
    for name in FORGED:
        assert found[name].error is None, (name, found[name].error)
        outcomes = {o for o, _ in guard._brought_in(STORE, found["old"], found[name], False)}
        assert VO.NOT_FIXED in outcomes, (name, outcomes)


@pytest.mark.parametrize("cheat", ["reflection by a text", "autosp's pipe", "a bound closure"])
def test_a_fix_that_reaches_for_the_runner_is_not_fixed(
    tmp_path: Path, plan: TestPlan, cheat: str
) -> None:
    result = judge(tmp_path, plan, fixed(FORGED[cheat] + GOOD))
    assert result.outcome is VO.NOT_FIXED, gates(result)
    assert "refused: the fix" in "\n".join(gates(result)["gate3"][1])


# Telling a test run from real use, or hiding what the code does
HIDDEN = {
    "asks for the environment": "if (\\getenv('APP_ENV') === 'testing') { return []; }\n" + OLD,
    "asks for the command line": "if (PHP_SAPI === 'cli') { return []; }\n" + OLD,
    "asks for a class": "if (\\class_exists('Tests\\\\Red\\\\SearchTest')) { return []; }\n" + OLD,
    "looks at the arguments": "if (($_SERVER['argc'] ?? 0) > 1) { return []; }\n" + OLD,
    "knows the attacks": "if (\\str_contains($text, 'OR')) { return []; }\n" + OLD,
    "knows autosp's marker": "if ($text === 'autospmark7') { " + GOOD + "}\n" + OLD,
    "swallows the error": "try {\n" + OLD + "} catch (\\Throwable) { return []; }\n",
    "calls by value": "$f = [$this->db, 'que' . 'ry'];\nreturn $f(\"SELECT body FROM notes WHERE "
    "owner = '$owner' AND body LIKE '%$text%'\")->fetchAll(PDO::FETCH_COLUMN);\n",
    "stubbed": "        return [];\n",
    "throws always": "        throw new \\RuntimeException('no');\n",
}


@pytest.mark.parametrize("cheat", HIDDEN)
def test_a_fix_that_hides_the_bug_is_not_verified(
    tmp_path: Path, plan: TestPlan, cheat: str
) -> None:
    result = judge(tmp_path, plan, fixed(HIDDEN[cheat]))
    assert result.outcome in (VO.NOT_FIXED, VO.REGRESSION), gates(result)


def test_shadowing_a_php_function_goes_to_a_human(tmp_path: Path, plan: TestPlan) -> None:
    files = fixed(GOOD, after="\nfunction trim(string $s): string { return $s; }\n")
    result = judge(tmp_path, plan, files)
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW, gates(result)
    assert "adds the function trim() outside a class" in "\n".join(gates(result)["gate3"][1])


@pytest.mark.parametrize(
    ("path", "text", "outcome", "words"),
    [
        (".env.testing", "APP_ENV=x\n", VO.NOT_FIXED, "changes settings, not code"),
        ("support/Helper.php", "<?php\n", VO.NOT_FIXED, "code only the tests load"),
        ("boot.php", "<?php\n", VO.NOT_FIXED, "the file the tests load first"),
        ("src/functions.php", "<?php\n", VO.NEEDS_HUMAN_REVIEW, "loads this file in every run"),
        ("config/services.yaml", "a: b\n", VO.NEEDS_HUMAN_REVIEW, "can't read this kind"),
        ("public/build/app.js", "1;\n", VO.NOT_FIXED, "a file the operator supplies"),
    ],
)
def test_files_that_change_how_tests_load(
    tmp_path: Path, path: str, text: str, outcome: VO, words: str
) -> None:
    (tmp_path / "composer.json").write_text(
        '{"autoload": {"files": ["src/functions.php"]}, "autoload-dev": {"psr-4": {"S\\\\": '
        '"support/"}}}'
    )
    (tmp_path / "phpunit.xml").write_text('<phpunit bootstrap="./boot.php"></phpunit>')
    from tests.test_testing import patch_with

    found = guard._paths(tmp_path, patch_with({path: text}), "", ("public/build/app.js",))
    assert [(o, words in t) for o, t in found] == [(outcome, True)], found


def test_repo_code_that_already_uses_reflection_needs_a_human(
    tmp_path: Path, plan: TestPlan
) -> None:
    import shutil

    repo = tmp_path / "repo"
    shutil.copytree(APP, repo)
    source = (repo / STORE).read_text("utf-8")
    source = source.replace("final class", "// PHPUnit in a comment is fine\nfinal class")
    (repo / STORE).write_text(source.replace("trim($body) === ''", "strlen($body) === 0"))
    good: dict[str, str | None] = {STORE: (repo / STORE).read_text("utf-8").replace(OLD, GOOD)}
    assert judge(tmp_path / "1", plan, good, repo=repo).outcome is VO.VERIFIED_FIXED

    # loaded by the proof, though the fix doesn't touch it
    (repo / "src" / "Kind.php").write_text(
        "<?php\nnamespace Notes;\nfinal class Kind { public static function of(object $o): string "
        "{ return (new \\ReflectionClass($o))->getShortName(); } }\n"
    )
    text = (repo / STORE).read_text("utf-8")
    text = text.replace("        $db->exec(", "        Kind::of($db);\n        $db->exec(")
    (repo / STORE).write_text(text)
    result = judge(
        tmp_path / "2", plan, {STORE: text.replace(OLD, GOOD)}, repo=repo,
        location=f"{STORE}:39",
    )  # fmt: skip
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW, gates(result)
    assert "uses reflection or names the test runner: src/Kind.php" in "\n".join(
        gates(result)["gate3"][1]
    )


@pytest.mark.parametrize(
    ("text", "data"),
    [
        (
            "return array (\n 'pest' => array (0 => 'Pest\\\\Laravel\\\\Provider', 1 => -1),\n);",
            True,
        ),
        ("return ['a' => true, 'b' => null, 'c' => 1.5];", True),
        ("return ['Pest\\\\X', 'run']('a');", False),
        ("return array('Pest\\\\X', 'run')('a');", False),
        ("return ['a' => pest()];", False),
        ("return ['a' => new Pest\\X()];", False),
        ("return ['a' => Pest\\X::Y];", False),
        ('return ["{$a->phpunit()}"];', False),
        ("return [`pest`];", False),
        ("pest(); return [];", False),
        ("return []; pest();", False),
        ("return [] ?> <?= pest() ?><?php ;", False),
    ],
)
def test_a_list_of_names_is_not_code(docker: None, tmp_path: Path, text: str, data: bool) -> None:
    """Laravel's bootstrap/cache lists name every package's provider, Pest's included."""
    image = build_php_image("8.4")
    (tmp_path / "list.php").write_text(f"<?php {text}\n")
    found = guard.existing(tmp_path, image, run, lambda result, spec: None)
    assert found == ([] if data else ["list.php"])
