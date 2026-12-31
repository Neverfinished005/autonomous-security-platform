<?php
// The process the suite runs in (Task 118, D-129). autosp's code runs first: it takes the signing key,
// loads the locked packages, listens to PHPUnit and then starts the runner's own start file.
declare(strict_types=1);

namespace Autosp;

/** What the channel remembers. Never in static properties: PHPUnit can set those back between tests. */
final class State
{
    public int $next = 0;

    /**
     * @param array<string, mixed> $config what the supervisor sent: the key, and own.php's settings
     * @param resource $pipe
     */
    public function __construct(public readonly array $config, public $pipe, public readonly int $pid)
    {
    }
}

final class Channel
{
    private static function state(): State
    {
        static $state = null;
        return $state ??= new State(
            json_decode((string) stream_get_contents(fopen('php://fd/4', 'r')), true),
            fopen('php://fd/3', 'w'),
            getmypid(),
        );
    }

    /** Before any code of the repo runs: takes the key, which can be read only once. */
    public static function open(): void
    {
        self::state();
    }

    /** Task 119, autosp's own tests only: before and after each test. In a Gate 2 run the call to
     * mark() shows up in Xdebug's trace, signed, and splits it into tests. */
    public static function around(string $id, string $edge): void
    {
        $config = self::state()->config;
        if ($config['marks'] ?? false) {
            static $n = 0;
            $n++;
            mark($n, $edge, $id, hash_hmac('sha256', "mark $n $edge $id", $config['marks']));
        }
    }

    /** Task 119: starts recording which lines run, if RED's test asked for a line. */
    public static function watch(): void
    {
        if (self::state()->config['line'] ?? false) {
            xdebug_start_code_coverage();
        }
    }

    public static function end(int $code): void
    {
        $line = self::state()->config['line'] ?? false;
        if ($line) {
            require_once __DIR__ . '/lines.php';
            $ran = line_ran($line[0], $line[1], xdebug_get_code_coverage());
            if ($ran !== null) {
                self::send(['k' => 'lines', 'ran' => $ran]);
            }
        }
        self::send(['k' => 'end', 'code' => $code]);
    }

    public static function send(array $event): void
    {
        $state = self::state();
        if (getmypid() !== $state->pid) {
            return; // a fork of the suite's: only the runner's own process reports
        }
        $body = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $line = hash_hmac('sha256', $state->next++ . " $body", $state->config['key']) . " $body\n";
        for ($at = 0; $at < strlen($line); $at += $n) {
            $n = fwrite($state->pipe, substr($line, $at));
            if ($n === false || $n === 0) {
                return; // the supervisor sees a cut-off line
            }
        }
    }

    /** A result raised by the repo's own code, not by the runner. */
    public static function foreign(string $where): void
    {
        self::send(['k' => 'foreign', 'm' => $where]);
    }

    public static function test(string $id, string $status, string $message = ''): void
    {
        self::send(['k' => 'test', 'id' => $id, 's' => $status, 'm' => substr($message, 0, 2000)]);
    }
}

/** Seen by Xdebug, not by PHP code: see Channel::around. */
function mark(int $n, string $edge, string $id, string $mac): void
{
}

function fail(string $why): never
{
    fwrite(STDERR, "autosp: $why\n");
    exit(2);
}

Channel::open();
for ($i = 0; file_exists('/tmp/autosp-trace/trace.xt'); $i++) {
    $i < 500 ? usleep(10000) : fail('the trace was not read');
}
[, $runner, $dir] = $argv;
$args = array_slice($argv, 3);
$root = '/workspace';
if (!@chdir("$root/$dir")) {
    fail("no folder $dir in the repo");
}
$autoload = "$root/vendor/autoload.php";
$start = ['phpunit' => 'phpunit/phpunit/phpunit', 'pest' => 'pestphp/pest/bin/pest'][$runner];
if (!is_file($autoload) || !is_file("$root/vendor/$start")) {
    fail("$runner is not in the repo's installed packages");
}
$_SERVER['argv'] = $GLOBALS['argv'] = ["vendor/bin/$runner", ...$args];
$_SERVER['argc'] = $GLOBALS['argc'] = count($_SERVER['argv']);
$_SERVER['SCRIPT_NAME'] = $_SERVER['SCRIPT_FILENAME'] = $_SERVER['PHP_SELF'] = "vendor/bin/$runner";
$GLOBALS['_composer_autoload_path'] = $autoload;
require $autoload;

Channel::watch();
$major = (int) explode('.', \PHPUnit\Runner\Version::id())[0];
if ($major >= 10) {
    require __DIR__ . '/events.php';
    \PHPUnit\Event\Facade::instance()->registerTracer(new Events());
    unset($runner, $args, $root, $autoload, $major);
    include "/workspace/vendor/$start";
} else {
    require __DIR__ . '/phpunit9.php';
    if (!defined('PHPUNIT_COMPOSER_INSTALL')) {
        define('PHPUNIT_COMPOSER_INSTALL', $autoload);
    }
    $code = (new Command9())->run($_SERVER['argv'], false);
    Channel::end($code);
    exit($code);
}
