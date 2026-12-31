<?php
// autosp's supervisor for PHP test runs (Task 118, D-129). It runs as a separate process from a PHP
// binary the sandbox user can't read, so the kernel keeps other processes out of its memory and
// its open files. The suite runs in a child; only this process writes autosp's lines.
//
// 1. Before any repo code runs, it prints the hash of a secret: AUTOSP-RUN <sha256>.
// 2. The child (child.php) sends signed, numbered events over its own pipe. What the suite prints is
//    passed on with a prefix, never read as a result.
// 3. When the child ends, every other process in the container is killed. Only then come the results
//    and the secret (AUTOSP-END <secret> <sha256 of secret and results>), which autosp checks.
//
// `own <folder> <target> [args]` runs autosp's own tests instead of the suite (Task 119): own.php.
// For Gate 2 the judging happens here too, on what Xdebug saw, never in the child.
declare(strict_types=1);

const MAX_LINE = 500;
const MAX_MESSAGE = 600;
const MAX_EVENT = 1 << 20;
const TRACE_DIR = '/tmp/autosp-trace';

/** One result per planned test, or a reason why the run can't be read. */
final class Results
{
    /** @var array<string, int> */
    public array $plan = [];
    /** @var array<string, array{0: string, 1: string, 2: int}> test => status, message, count */
    public array $seen = [];
    /** @var list<array{0: string, 1: string, 2: string}> errors in hooks: name, message, and the
     * test or class whose own failure already counts it ('' for none) */
    public array $extra = [];
    public bool $planned = false;
    public ?int $end = null;
    public string $broken = '';
    public string $reached = 'unknown';
    public int $signal = 0; // what killed the runner's process, if anything did
    private const RANK = ['passed' => 0, 'skipped' => 1, 'failed' => 2, 'errors' => 3];

    public function take(array $e): void
    {
        switch ($e['k'] ?? '') {
            case 'plan':
                if ($this->planned) {
                    $this->broken = 'the suite was started twice';
                }
                $this->planned = true;
                $this->plan = array_count_values($e['ids']);
                break;
            case 'test':
                if ($this->end !== null || !$this->planned || !isset(self::RANK[$e['s']])) {
                    $this->broken = 'a result outside the test run';
                    break;
                }
                [$s, $m, $n] = $this->seen[$e['id']] ?? ['passed', '', 0];
                $worse = self::RANK[$e['s']] >= self::RANK[$s];
                $this->seen[$e['id']] = $worse ? [$e['s'], $e['m'], $n + 1] : [$s, $m, $n + 1];
                break;
            case 'extra':
                $this->extra[] = [$e['id'], $e['m'], $e['of'] ?? ''];
                break;
            case 'end':
                if ($this->end !== null || !$this->planned) {
                    $this->broken = 'the end was reported twice, or before the start';
                }
                $this->end = $e['code'];
                break;
            case 'lines': // Task 119: did the finding's line run?
                $this->reached = $e['ran'] ? 'yes' : ($this->reached === 'yes' ? 'yes' : 'no');
                break;
            case 'foreign':
                $this->broken = 'a result was reported by code outside the test runner: '
                    . substr((string) $e['m'], 0, 200);
                break;
            default:
                $this->broken = 'an unknown event';
        }
    }

    /** @return list<array{name: string, status: string, message: string}> */
    public function lines(?int $exit): array
    {
        $out = [];
        $none = $this->end !== null && $exit !== 0 && $this->broken === ''
            ? 'autosp: not run: the runner ended the run before this test'
            : 'autosp: this test gave no result';
        foreach ($this->plan as $id => $n) {
            $id = (string) $id;
            [$s, $m] = $this->seen[$id] ?? ['errors', $none];
            for ($i = 0; $i < $n; $i++) {
                $out[] = ['name' => $id, 'status' => $s, 'message' => $m];
            }
        }
        foreach ($this->seen as $id => [$s, $m]) {
            if (!isset($this->plan[$id])) {
                $this->extra[] = [(string) $id, "autosp: a result for a test that was not planned ($s) $m", ''];
            }
        }
        $counted = [];
        foreach ($this->seen as $id => [$s]) {
            if (in_array($s, ['failed', 'errors'], true)) {
                $counted[(string) $id] = $counted[explode('::', (string) $id)[0]] = true;
            }
        }
        foreach ($this->extra as [$id, $m, $of]) {
            if ($of !== '' && isset($counted[$of])) {
                continue;
            }
            $out[] = ['name' => $id, 'status' => 'errors', 'message' => $m];
        }
        $bad = count(array_filter($out, fn($t) => in_array($t['status'], ['failed', 'errors'], true)));
        $why = $this->broken;
        if ($why === '' && $this->end === null) {
            $why = $this->planned ? 'the run stopped before its end' : 'the run stopped before any test';
            $why .= $this->signal ? " (killed by signal {$this->signal})" : " (exit code $exit)";
        } elseif ($why === '' && $this->end !== $exit) {
            $why = "the runner ended with {$this->end}, its process with " . ($exit ?? 'a signal');
        } elseif ($why === '' && $exit !== 0 && $bad === 0) {
            $why = "the runner failed the run (exit code $exit) although no test failed: a warning, "
                . 'a deprecation or a risky test it is set to fail on';
        } elseif ($why === '' && $exit === 0 && $bad > 0) {
            $why = 'the runner passed a run in which a test failed';
        }
        if ($why !== '') {
            $out[] = ['name' => 'autosp', 'status' => 'errors', 'message' => "autosp: $why"];
        }
        // Problems last: only the end of a long output is kept.
        usort($out, fn($a, $b) => self::RANK[$a['status']] <=> self::RANK[$b['status']]);
        return $out;
    }
}

function clean(string $text, int $limit): string
{
    $text = mb_scrub(str_replace("\r", '', $text), 'UTF-8');
    return mb_substr((string) preg_replace('/autosp-/i', 'autosp_', $text), 0, $limit, 'UTF-8');
}

/** Whole lines from $buffer (the rest stays in it); a line that never ends is cut. */
function whole(string &$buffer, int $max): array
{
    $parts = explode("\n", $buffer);
    $buffer = (string) array_pop($parts);
    if (strlen($buffer) > $max) {
        $parts[] = $buffer;
        $buffer = '';
    }
    return $parts;
}

/**
 * Runs the tests in the child and reads its results.
 *
 * @param list<string> $args what child.php gets
 * @param list<string> $flags PHP options for the child
 * @param array<string, mixed> $config for child.php, beside the signing key
 * @param ?callable(string): void $traced gets each line of Xdebug's trace
 * @return array{0: Results, 1: ?int} the results and the child's exit code
 */
function run_child(array $args, array $flags = [], array $config = [], ?callable $traced = null): array
{
    $key = bin2hex(random_bytes(32));
    $fifo = null;
    if ($traced !== null) {
        // Xdebug opens the pipe before the child runs any PHP; child.php waits until its name is gone
        $path = TRACE_DIR . '/trace.xt';
        if (!mkdir(TRACE_DIR, 0700) || !posix_mkfifo($path, 0600) || !($fifo = fopen($path, 'rn'))) {
            fwrite(STDERR, "autosp: the trace pipe could not be made\n");
            exit(2);
        }
    }
    $env = array_filter(getenv(), fn($k) => !str_starts_with($k, 'AUTOSP_'), ARRAY_FILTER_USE_KEY);
    $child = proc_open(
        ['/usr/local/bin/php', '-d', 'memory_limit=-1', ...$flags, __DIR__ . '/child.php', ...$args],
        [['file', '/dev/null', 'r'], ['pipe', 'w'], ['pipe', 'w'], ['pipe', 'w'], ['pipe', 'r']],
        $pipes,
        null,
        $env,
    );
    if ($child === false) {
        fwrite(STDERR, "autosp: the test runner did not start\n");
        exit(2);
    }
    fwrite($pipes[4], json_encode(['key' => $key] + $config, JSON_THROW_ON_ERROR));
    fclose($pipes[4]);

    $results = new Results();
    $next = 0;
    $open = [1 => $pipes[1], 2 => $pipes[2], 3 => $pipes[3]];
    $buffers = [1 => '', 2 => '', 3 => '', 4 => ''];
    if ($fifo !== null) {
        $open[4] = $fifo;
    }
    foreach ($open as $p) {
        stream_set_blocking($p, false);
    }
    $event = function (string $line) use ($results, $key, &$next): void {
        [$mac, $body] = explode(' ', $line, 2) + ['', ''];
        if (!hash_equals(hash_hmac('sha256', "$next $body", $key), $mac)) {
            $results->broken = 'something other than the test runner wrote to the results';
            return;
        }
        $next++;
        $results->take(json_decode($body, true, 8, JSON_THROW_ON_ERROR));
    };
    $exit = null;
    $ended = $named = false;
    while ($open !== []) {
        $read = array_values($open);
        $write = $except = null;
        @stream_select($read, $write, $except, 0, 200000);
        foreach ($open as $n => $p) {
            $data = fread($p, 65536);
            if ($data === '' || $data === false) {
                // the trace pipe reads as ended until Xdebug opens it
                if ($n === 4 ? $ended : feof($p)) {
                    unset($open[$n]);
                }
                continue;
            }
            if ($n === 4 && !$named) {
                $named = unlink(TRACE_DIR . '/trace.xt');
            }
            $buffers[$n] .= $data;
            if ($n === 4) {
                $lines = explode("\n", $buffers[4]);
                $buffers[4] = array_pop($lines);
                foreach ($lines as $line) {
                    $traced($line);
                }
                continue;
            }
            foreach (whole($buffers[$n], $n === 3 ? MAX_EVENT : 65536) as $line) {
                if ($n === 3) {
                    $event($line);
                } elseif (trim($line) !== '') {
                    fwrite($n === 1 ? STDOUT : STDERR, ($n === 1 ? '| ' : '! ') . clean($line, MAX_LINE) . "\n");
                }
            }
        }
        if (!$ended) {
            $status = proc_get_status($child);
            if (!$status['running']) {
                $ended = true;
                $exit = $status['signaled'] ? null : $status['exitcode'];
                $results->signal = $status['signaled'] ? $status['termsig'] : 0;
                posix_kill(-1, SIGKILL); // what the suite left running; pid 1 and this one are spared
            }
        }
    }
    if (!$ended) {
        $code = proc_close($child);
        $exit = $code < 0 ? null : $code;
    }
    posix_kill(-1, SIGKILL);
    if ($buffers[3] !== '') {
        $results->broken = 'a result was cut off';
    }
    foreach ([1, 2] as $n) {
        if (trim($buffers[$n]) !== '') {
            fwrite($n === 1 ? STDOUT : STDERR, ($n === 1 ? '| ' : '! ') . clean($buffers[$n], MAX_LINE) . "\n");
        }
    }
    return [$results, $exit];
}

// Nothing a setup command left running may write next to the results: only pid 1 and this stay.
posix_kill(-1, SIGKILL);

$secret = bin2hex(random_bytes(32));
fwrite(STDOUT, 'AUTOSP-RUN ' . hash('sha256', $secret) . "\n");
fflush(STDOUT);

if ($argv[1] === 'own') {
    require __DIR__ . '/own.php';
    $lines = \Autosp\Own\run(array_slice($argv, 2));
} else {
    [$results, $exit] = run_child(array_slice($argv, 1));
    $lines = $results->lines($exit);
}

$counts = ['passed' => 0, 'failed' => 0, 'errors' => 0, 'skipped' => 0];
$block = '';
$json = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR;
foreach ($lines as $t) {
    $counts[$t['status']]++;
    $t['name'] = clean($t['name'], 300);
    // judge.php's own words, which the verifier looks for; a suite's test name always holds '::'
    $own = preg_match('/^test_p\d{3}$/D', $t['name'])
        && preg_match('/^autosp-(?:sql|html|cmd)-unobservable: [A-Za-z ()]+$/D', $t['message']);
    $t['message'] = $own ? $t['message'] : clean($t['message'], MAX_MESSAGE);
    $block .= 'AUTOSP-TEST ' . json_encode($t, $json) . "\n";
}
$block .= 'AUTOSP-SUMMARY ' . json_encode($counts, $json) . "\n";
fwrite(STDOUT, $block . "AUTOSP-END $secret " . hash('sha256', $secret . "\n" . $block) . "\n");
exit($counts['failed'] + $counts['errors'] === 0 && $counts['passed'] > 0 ? 0 : 1);
