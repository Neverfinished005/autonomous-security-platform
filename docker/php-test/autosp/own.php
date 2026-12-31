<?php
// autosp's own tests in a PHP repo (Task 119, D-130): RED's test, or a Gate 2 rule. Runs in the
// supervisor. The files in <target> are read-only; copies go to autosp_run, each with the class
// named after its file, because one run loads many versions of RED's class.
//
// A Gate 2 file is one JSON object, not PHP: {"rule", "baseline", "variants", "payloads"}. The child
// runs RED's test once to warm up, twice with the harmless marker and once per attack, under
// Xdebug's function trace. What reached the database, a shell or the page is read from that trace
// here (seen.php) and judged here (judge.php). Whether RED's own asserts pass is not looked at.
declare(strict_types=1);

namespace Autosp\Own;

require __DIR__ . '/code.php';

const RUN_DIR = '/workspace/autosp_run';
// Nothing the child runs may stop or change the trace; the settings can't be changed at run time.
const TRACE_FLAGS = [
    '-d', 'zend_extension=xdebug', '-d', 'xdebug.mode=trace', '-d', 'xdebug.start_with_request=yes',
    '-d', 'xdebug.output_dir=/tmp/autosp-trace', '-d', 'xdebug.trace_output_name=trace',
    '-d', 'xdebug.trace_format=1', '-d', 'xdebug.use_compression=0', '-d', 'xdebug.collect_return=1',
    '-d', 'xdebug.var_display_max_data=-1', '-d', 'xdebug.var_display_max_children=128',
    '-d', 'xdebug.var_display_max_depth=1',
    '-d', 'disable_functions=xdebug_start_trace,xdebug_stop_trace,xdebug_get_tracefile_name,xdebug_info',
];
const LINE_FLAGS = ['-d', 'zend_extension=xdebug', '-d', 'xdebug.mode=coverage'];

/** RED's class, renamed to $name; a text if the file is not one plain test class. */
function renamed(string $source, string $name): string|array
{
    try {
        $tokens = \PhpToken::tokenize($source, TOKEN_PARSE);
    } catch (\ParseError $e) {
        return "the test is not valid PHP: {$e->getMessage()} on line {$e->getLine()}";
    }
    $code = array_values(array_filter($tokens, fn($t) => !$t->isIgnorable()));
    $class = null;
    $depth = 0;
    foreach ($code as $i => $t) {
        $after = $code[$i + 1] ?? null;
        $before = $code[$i - 1] ?? null;
        if ($t->is(['{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) {
            $depth++;
        } elseif ($t->is('}')) {
            $depth--;
        } elseif ($depth === 0 && $t->is([T_FUNCTION, T_INTERFACE, T_TRAIT, T_ENUM, T_CONST])
            && !($t->is(T_FUNCTION) && $before?->is(T_USE)) && !($t->is(T_CONST) && $before?->is(T_USE))) {
            return 'put everything inside the one test class: ' . $t->text . ' found outside it';
        } elseif ($depth === 0 && $t->is(T_CLASS) && $after?->is(T_STRING)) {
            if ($class !== null) {
                return 'one class in the test file, please: there are several';
            }
            $class = $after;
        }
    }
    if ($class === null) {
        return 'no test class in the file';
    }
    $old = $class->text;
    $out = '';
    foreach ($tokens as $t) {
        $out .= $t === $class || ($t->is(T_STRING) && $t->text === $old) ? $name : $t->text;
    }
    return [$out];
}

/** The PHPUnit settings file a run in $folder would use, in PHPUnit's order. */
function settings_file(string $folder, array $args): ?string
{
    foreach ($args as $i => $arg) {
        if (in_array($arg, ['-c', '--configuration'], true)) {
            $given = $args[$i + 1] ?? '';
        } elseif (str_starts_with($arg, '--configuration=')) {
            $given = substr($arg, 16);
        } else {
            continue;
        }
        $path = str_starts_with($given, '/') ? $given : "$folder/$given";
        $folder = is_dir($path) ? $path : null;
        if ($folder === null) {
            return is_file($path) ? $path : null;
        }
    }
    foreach (['phpunit.xml', 'phpunit.dist.xml', 'phpunit.xml.dist'] as $name) {
        if (is_file("$folder/$name")) {
            return "$folder/$name";
        }
    }
    return null;
}

/** Of the operator's test arguments, those that say how to set up, not which tests to run. */
function setup_args(array $args): array
{
    $keep = [];
    foreach ($args as $i => $arg) {
        if (in_array($arg, ['-c', '--configuration', '--bootstrap'], true)) {
            array_push($keep, $arg, $args[$i + 1] ?? '');
        } elseif (preg_match('/^--(configuration|bootstrap)=/', $arg)) {
            $keep[] = $arg;
        }
    }
    return $keep;
}

/** In this copy of the repo only: one test must not stop the others or run in its own process. */
function relax(?string $settings): void
{
    if ($settings === null) {
        return;
    }
    $xml = (string) file_get_contents($settings);
    $names = 'stopOn\w+|processIsolation|failOn\w+|requireCoverageMetadata|beStrict\w+';
    $new = preg_replace("/\\b($names)(\\s*=\\s*)([\"'])true\\3/i", '$1$2$3false$3', $xml);
    if ($new !== $xml && file_put_contents($settings, $new) === false) {
        fwrite(STDERR, "autosp: $settings can't be written\n");
    }
}

/** One line for autosp when nothing could be run. */
function problem(string $why): array
{
    return [['name' => 'autosp', 'status' => 'errors', 'message' => "autosp: $why"]];
}

/** @return list<array{name: string, status: string, message: string}> */
function run(array $args): array
{
    [$folder, $target] = $args;
    $args = array_slice($args, 2);
    $files = [];
    foreach (glob("/workspace/$target/*.php") as $path) {
        $files[basename($path, '.php')] = (string) file_get_contents($path);
    }
    if ($files === []) {
        return problem('no test file');
    }
    $gate = null;
    if (count($files) === 1 && str_starts_with(reset($files), '{')) {
        $gate = json_decode(reset($files), true, 8, JSON_THROW_ON_ERROR);
        $files = ['AutospA000Test' => $gate['baseline']];
        $files['AutospB000Test'] = $files['AutospB001Test'] = $gate['baseline'];
        foreach ($gate['variants'] as $i => $source) {
            $files[sprintf('AutospV%03dTest', $i)] = $source;
        }
    }
    if (file_exists(RUN_DIR) || !mkdir(RUN_DIR)) {
        return problem('the repo has a folder named autosp_run');
    }
    foreach ($files as $name => $source) {
        $made = renamed($source, $name);
        if (is_string($made)) {
            return problem($made);
        }
        file_put_contents(RUN_DIR . "/$name.php", $made[0]);
    }
    $here = $folder === '.' ? '/workspace' : "/workspace/$folder";
    relax(settings_file($here, $args));
    $child = [
        'phpunit', $folder, '--no-coverage', '--no-logging', '--do-not-cache-result',
        '--order-by=default', ...setup_args($args), RUN_DIR,
    ];
    if ($gate === null) {
        $line = preg_match('/^(.+):(\d+)$/', (string) getenv('AUTOSP_LINE'), $m) ? [$m[1], (int) $m[2]] : null;
        [$results, $exit] = \run_child($child, $line ? LINE_FLAGS : [], ['line' => $line]);
        if ($line && preg_match('/^[0-9a-f]{32}$/', $mark = (string) getenv('AUTOSP_LINE_MARK'))) {
            fwrite(STDOUT, "AUTOSP-LINE $mark {$results->reached}\n");
        }
        return $results->lines($exit);
    }
    require __DIR__ . '/seen.php';
    require __DIR__ . '/judge.php';
    $key = bin2hex(random_bytes(32));
    $seen = new \Autosp\Seen(fn(string $what) => hash_hmac('sha256', $what, $key));
    [$results, $exit] = \run_child($child, TRACE_FLAGS, ['marks' => $key], $seen->line(...));
    fwrite(STDOUT, 'AUTOSP-LOADED ' . json_encode(array_slice($seen->suspicious(), 0, 20), JSON_UNESCAPED_SLASHES) . "\n");
    if ($results->broken !== '' || $results->end === null || $seen->broken !== '') {
        $why = $results->broken ?: $seen->broken ?: 'the run stopped before its end';
        return problem("$why (exit code " . ($exit ?? 'none, killed by a signal') . ')');
    }
    return \Autosp\Judge\gate($gate, $seen);
}
