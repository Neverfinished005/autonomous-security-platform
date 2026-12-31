<?php
// What autosp's tests made PHP do, read from Xdebug's function trace (Task 119, D-130). The trace is
// written by the extension, not by PHP code, into a pipe only this process reads: code under test
// can't take a line back, stop the trace or change its settings. Lines a test caused are found
// between two calls to Autosp\mark(), signed with the run's key.
declare(strict_types=1);

namespace Autosp;

final class Seen
{
    /** @var array<string, array{sql: list<array{0: string, 1: string}>, given: list<string>, html: list<string>, run: list<array{0: bool, 1: string|list<string>}>}> */
    public array $tests = []; // class name => what its tests did, in order
    public string $broken = '';
    private ?string $test = null; // the class whose test is running
    private int $marks = 0;
    /** @var array<int, true> calls whose return value is HTML */
    private array $wanted = [];
    /** @var array<string, true> the repo's own files that were loaded, tests left out */
    private array $loaded = [];

    // Where the SQL text is among the arguments; -1: the last one
    private const SQL = [
        'mysqli_query' => 1, 'mysqli_prepare' => 1, 'mysqli_multi_query' => 1,
        'mysqli_real_query' => 1, 'mysqli_execute_query' => 1, 'mysqli_stmt_prepare' => 1,
        'pg_query' => -1, 'pg_send_query' => 1, 'pg_prepare' => -1, 'pg_send_prepare' => 2,
        'pg_query_params' => -2, 'pg_send_query_params' => 1,
    ];
    private const SQL_METHOD = '/^(?:PDO|Pdo\\\\\w+|mysqli|mysqli_stmt|SQLite3)->'
        . '(?:prepare|query|exec|multi_query|real_query|execute_query|querySingle)$/';
    private const GIVEN = '/^(?:(?:PDOStatement|mysqli_stmt|SQLite3Stmt)->(?:bind\w+|execute)'
        . '|mysqli_stmt_(?:bind_param|execute)|pg_(?:send_)?execute|(?:pg_|mysqli_)\w*(?:params|execute_query)'
        . '|mysqli->execute_query)$/';
    private const RUN = ['exec' => 1, 'shell_exec' => 1, 'system' => 1, 'passthru' => 1,
        'popen' => 1, 'proc_open' => 1, 'pcntl_exec' => 1, 'mail' => 1];
    private const BUFFER = ['ob_get_clean' => 1, 'ob_get_contents' => 1, 'ob_get_flush' => 1];
    // PHPUnit's text assertions: the second argument is the text RED's test looked at
    private const LOOKED = '/::assert(?:StringNotContains|StringContains|DoesNotMatchRegular|MatchesRegular|StringNotMatches|StringMatches)\w*$/';

    public function __construct(private readonly \Closure $signed)
    {
    }

    /** One line of the trace: level, call number, 0 entry | 1 exit | R return value, ... */
    public function line(string $line): void
    {
        $f = explode("\t", $line, 12);
        if (($f[2] ?? '') === 'R') {
            if (isset($this->wanted[$f[1]])) {
                unset($this->wanted[$f[1]]);
                $this->html(self::text($f[5] ?? ''));
            }
            return;
        }
        if (($f[2] ?? '') !== '0' || !isset($f[10])) {
            return;
        }
        [$name, $own] = [$f[5], $f[6] === '1'];
        if ($own && $name === 'Autosp\mark') {
            $this->mark(array_map(self::text(...), explode("\t", $f[11] ?? '')));
        } elseif ($f[7] !== '') {
            $this->load($f[7]);
        } elseif ($this->test === null) {
            return;
        } elseif ($own) {
            if (str_ends_with($name, '->setContent') && preg_match('/Response->/', $name) && !preg_match('/Json|Binary|Stream/', $name)) {
                $this->html(self::text($f[11] ?? ''));
            } elseif (preg_match(self::LOOKED, $name)) {
                $this->html(self::text(explode("\t", $f[11] ?? '')[1] ?? ''));
            }
        } else {
            $this->internal($name, $f[1], explode("\t", $f[11] ?? ''));
        }
    }

    private function internal(string $name, string $call, array $args): void
    {
        $now = &$this->tests[$this->test];
        if (isset(self::BUFFER[$name])) {
            $this->wanted[$call] = true;
            return;
        }
        $at = preg_match(self::SQL_METHOD, $name) ? 0 : (self::SQL[$name] ?? null);
        if ($at !== null) {
            $text = $at < 0 ? $args[count($args) + $at] ?? '' : $args[$at] ?? '';
            $now['sql'][] = [$name, self::text($text) ?? $text];
            unset($args[$at < 0 ? count($args) + $at : $at]);
        }
        if (preg_match(self::GIVEN, $name) || ($at !== null && count($args) > 1)) {
            $now['given'][] = implode("\t", $args);
        }
        if ($name === 'mail') { // its last argument is added to a command line
            if (isset($args[4])) {
                $now['run'][] = [true, 'sendmail ' . (self::text($args[4]) ?? '')];
            }
        } elseif ($name === 'pcntl_exec') {
            $now['run'][] = [false, [self::text($args[0]) ?? '', ...self::items($args[1] ?? '')]];
        } elseif (isset(self::RUN[$name])) {
            $text = self::text($args[0] ?? '');
            $now['run'][] = $text !== null ? [true, $text] : [false, self::items($args[0] ?? '')];
        }
    }

    private function mark(array $args): void
    {
        [$n, $edge, $id, $mac] = $args + ['', '', '', ''];
        $this->marks++;
        if ((int) $n !== $this->marks || !hash_equals(($this->signed)("mark $n $edge $id"), (string) $mac)) {
            $this->broken = 'the trace holds a mark that is not autosp\'s';
            return;
        }
        $class = explode('::', $id)[0];
        $class = substr((string) strrchr("\\$class", '\\'), 1);
        $this->test = $edge === 'start' ? $class : null;
        $this->tests[$class] ??= ['sql' => [], 'given' => [], 'html' => [], 'run' => []];
    }

    private function html(?string $text): void
    {
        if ($text === null || $text === '' || $this->test === null) {
            return;
        }
        if (preg_match('/^\s*[\[{"]/', $text) && json_validate($text)) {
            return; // JSON is not a page
        }
        $this->tests[$this->test]['html'][] = $text;
    }

    private function load(string $path): void
    {
        if (str_starts_with($path, '/workspace/')) {
            $this->loaded[substr($path, 11)] = true;
        }
    }

    /** The repo's own files this run loaded that use reflection or name the test runner. */
    public function suspicious(): array
    {
        $out = [];
        foreach (array_keys($this->loaded) as $path) {
            if (preg_match('~^(?:vendor|autosp_run|autosp_red|autosp_verify)/|(?:^|/)(?:tests?|tst)/~i', $path)) {
                continue;
            }
            $source = (string) @file_get_contents("/workspace/$path");
            if (data_only($source)) {
                continue;
            }
            foreach (hits($path, $source) as [$why, $what, $line]) {
                if (in_array($why, ['runner', 'reflection'], true)) {
                    $out[] = ['path' => $path, 'line' => $line, 'what' => $what];
                    break;
                }
            }
        }
        return $out;
    }

    /** A string as Xdebug writes it: quoted, control characters escaped. Null: not a string. */
    public static function text(string $value): ?string
    {
        if (strlen($value) < 2 || $value[0] !== "'" || $value[-1] !== "'") {
            return preg_match('/^-?\d+$/', $value) ? $value : null;
        }
        return stripcslashes(substr($value, 1, -1));
    }

    /** The strings of an array: [0 => 'ls', 1 => '-l'] */
    private static function items(string $value): array
    {
        preg_match_all("/ ?(?:\\d+|'(?:[^'\\\\]|\\\\.)*') => ('(?:[^'\\\\]|\\\\.)*'|[^,\\]]*)/s", $value, $m);
        return array_map(fn($v) => self::text($v) ?? $v, $m[1]);
    }
}
