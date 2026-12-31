<?php
// PHPUnit 9.6, which has no event system: the same events from its listener interface.
declare(strict_types=1);

namespace Autosp;

use PHPUnit\Framework\{AssertionFailedError, SelfDescribing, Test, TestListener, TestSuite, Warning};

final class Command9 extends \PHPUnit\TextUI\Command
{
    protected function handleCustomTestSuite(): void
    {
        $this->arguments['listeners'][] = new Listener9();
    }
}

final class Listener9 implements TestListener
{
    private bool $planned = false;
    private bool $quiet = false; // the running test has a result other than passed

    private static function id(Test $test): string
    {
        return $test instanceof SelfDescribing ? $test->toString() : $test::class;
    }

    private function result(Test $test, string $status, \Throwable $t): void
    {
        $this->quiet = true;
        if ($test instanceof TestSuite) {
            Channel::send(['k' => 'extra', 'id' => $test->getName(), 'm' => $t->getMessage()]);
            return;
        }
        Channel::test(self::id($test), $status, $t::class . ': ' . $t->getMessage());
    }

    public function startTestSuite(TestSuite $suite): void
    {
        if ($this->planned) {
            return;
        }
        $this->planned = true;
        $ids = [];
        foreach (new \RecursiveIteratorIterator($suite->getIterator()) as $test) {
            $ids[] = self::id($test);
        }
        Channel::send(['k' => 'plan', 'ids' => $ids]);
    }

    public function endTestSuite(TestSuite $suite): void {}

    public function startTest(Test $test): void
    {
        $this->quiet = false;
        Channel::around(self::id($test), 'start');
    }

    public function endTest(Test $test, float $time): void
    {
        Channel::around(self::id($test), 'end');
        if (!$this->quiet) {
            Channel::test(self::id($test), 'passed');
        }
    }

    public function addError(Test $test, \Throwable $t, float $time): void
    {
        $this->result($test, 'errors', $t);
    }

    public function addWarning(Test $test, Warning $e, float $time): void
    {
        $this->result($test, 'errors', $e);
    }

    public function addFailure(Test $test, AssertionFailedError $e, float $time): void
    {
        $this->result($test, 'failed', $e);
    }

    public function addIncompleteTest(Test $test, \Throwable $t, float $time): void
    {
        $this->result($test, 'skipped', $t);
    }

    public function addRiskyTest(Test $test, \Throwable $t, float $time): void {}

    public function addSkippedTest(Test $test, \Throwable $t, float $time): void
    {
        $this->result($test, 'skipped', $t);
    }
}
