<?php
// The process the suite runs in (Task 118, D-129). autosp's code runs first: it takes the signing key,
// loads the locked packages, listens to PHPUnit and then starts the runner's own start file.
declare(strict_types=1);

namespace Autosp;

/** What the channel remembers. Never in static properties: PHPUnit can set those back between tests. */
final class State
{
    public int $next = 0;

    /** @param resource $pipe */
    public function __construct(public readonly string $key, public $pipe, public readonly int $pid)
    {
    }
}

final class Channel
{
    private static function state(): State
    {
        static $state = null;
        return $state ??= new State(
            (string) stream_get_contents(fopen('php://fd/4', 'r')),
            fopen('php://fd/3', 'w'),
            getmypid(),
        );
    }

    /** Before any code of the repo runs: takes the key, which can be read only once. */
    public static function open(): void
    {
        self::state();
    }

    public static function send(array $event): void
    {
        $state = self::state();
        if (getmypid() !== $state->pid) {
            return; // a fork of the suite's: only the runner's own process reports
        }
        $body = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $line = hash_hmac('sha256', $state->next++ . " $body", $state->key) . " $body\n";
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

function fail(string $why): never
{
    fwrite(STDERR, "autosp: $why\n");
    exit(2);
}

Channel::open();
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
    Channel::send(['k' => 'end', 'code' => $code]);
    exit($code);
}
