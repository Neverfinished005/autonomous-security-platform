<?php
// PHPUnit 10 and later, and Pest, which runs on it: every result comes from PHPUnit's event system.
declare(strict_types=1);

namespace Autosp;

use PHPUnit\Event\Event;

final class Events implements \PHPUnit\Event\Tracer\Tracer
{
    public function trace(Event $event): void
    {
        $name = substr(strrchr($event::class, '\\'), 1);
        $kind = explode('\\', $event::class)[2] ?? '';
        if ($kind === 'Test') {
            $this->test($name, $event);
        } elseif ($kind === 'TestSuite' && $name === 'Skipped') {
            foreach ($event->testSuite()->tests()->asArray() as $test) {
                Channel::test($test->id(), 'skipped', $event->message());
            }
        } elseif ($kind === 'TestRunner' && $name === 'ExecutionStarted') {
            $tests = $event->testSuite()->tests()->asArray();
            Channel::send(['k' => 'plan', 'ids' => array_map(fn($t) => $t->id(), $tests)]);
        } elseif ($kind === 'Application' && $name === 'Finished') {
            Channel::end($event->shellExitCode());
        }
    }

    /** The file that raised the event now being handled, if it isn't PHPUnit's or Pest's. */
    private static function foreign(): string
    {
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 16) as $frame) {
            if (($frame['class'] ?? '') === \PHPUnit\Event\DispatchingEmitter::class) {
                $file = $frame['file'] ?? 'a callback';
                $own = preg_match('~^/workspace/vendor/(phpunit/phpunit|pestphp/pest)/~', $file);
                return $own ? '' : $file;
            }
        }
        return ''; // passed on later, or from PHPUnit's own process for one test
    }

    private function test(string $name, Event $event): void
    {
        if ($name === 'PreparationStarted' || $name === 'Finished') {
            Channel::around($event->test()->id(), $name === 'Finished' ? 'end' : 'start');
        }
        $status = [
            'Passed' => 'passed', 'Failed' => 'failed', 'Errored' => 'errors',
            'Skipped' => 'skipped', 'MarkedIncomplete' => 'skipped',
        ][$name] ?? null;
        if ($status !== null && ($where = self::foreign()) !== '') {
            Channel::foreign($where);
        }
        if ($status !== null) {
            $why = match (true) {
                $status === 'passed' => '',
                $name === 'Skipped' => $event->message(),
                default => $event->throwable()->className() . ': ' . $event->throwable()->message(),
            };
            Channel::test($event->test()->id(), $status, $why);
        } elseif (preg_match('/^(Before|After|Pre|Post).*(Errored|Failed)$/', $name)) {
            $where = method_exists($event, 'testClassName') ? $event->testClassName()
                : $event->test()->id();
            $t = $event->throwable();
            // One test's own hook fails that test too; a whole class's hook may fail none.
            $of = preg_match('/^(BeforeFirst|AfterLast)/', $name) ? '' : $where;
            Channel::send(['k' => 'extra', 'id' => "$where $name", 'of' => $of,
                'm' => substr($t->className() . ': ' . $t->message(), 0, 2000)]);
        }
    }
}
