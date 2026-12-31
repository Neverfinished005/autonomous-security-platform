<?php
// Reads PHP source, never runs it (Task 119, D-130), with PHP's own tokenizer. What a fix may not
// use, and what only a person can judge: anything that could reach the test runner or autosp's
// reporter, or tell a test run from real use. The verdict is autosp's (autosp.php.guard).
declare(strict_types=1);

namespace Autosp;

const NEVER = [ // function or method name => why
    'invade' => 'reflection', 'bindto' => 'reflection', 'debug_backtrace' => 'reflection',
    'debug_print_backtrace' => 'reflection', 'class_alias' => 'loading',
    'spl_autoload_register' => 'loading', 'spl_autoload_unregister' => 'loading',
    'spl_autoload_functions' => 'loading', 'spl_autoload_call' => 'loading',
    'set_include_path' => 'loading', 'stream_wrapper_register' => 'loading',
    'stream_wrapper_unregister' => 'loading', 'stream_wrapper_restore' => 'loading',
    'stream_filter_register' => 'loading', 'dl' => 'loading', 'eval' => 'loading',
    'ini_set' => 'settings', 'ini_alter' => 'settings', 'ini_restore' => 'settings',
    'register_shutdown_function' => 'settings', 'register_tick_function' => 'settings',
    'get_declared_classes' => 'reflection', 'get_mangled_object_vars' => 'reflection',
    'get_included_files' => 'reflection', 'get_required_files' => 'reflection',
    'gc_status' => 'reflection', 'ffi' => 'reflection',
];
const NEVER_PREFIX = '/^(?:xdebug_|pcov|posix_|pcntl_|uopz_|runkit|opcache_)/i';
// In a name's parts and in texts: the runners, autosp and PHP's reflection classes
const RUNNER_PART = '/^(?:phpunit|pest|pestphp|autosp|paratest)$/i';
const REFLECTION_PART = '/^(?:reflection\w*|reflector)$/i';
const TEXT = '~autosp|phpunit|\bpest\b|pestphp|reflection(?:class|method|property|object|function|named|enum|generator|parameter|ext)|/proc/|php://(?:fd|filter)~i';
const UNSURE = [
    'call_user_func' => 1, 'call_user_func_array' => 1, 'forward_static_call' => 1,
    'forward_static_call_array' => 1, 'unserialize' => 1, 'getenv' => 1, 'putenv' => 1, 'env' => 1,
    'php_sapi_name' => 1, 'php_sapi' => 1, 'defined' => 1, 'constant' => 1, 'class_exists' => 1,
    'function_exists' => 1, 'method_exists' => 1, 'interface_exists' => 1, 'is_callable' => 1,
    'runningunittests' => 1, 'runninginconsole' => 1, 'environment' => 1, 'extract' => 1,
    'parse_str' => 1, 'get_object_vars' => 1, 'get_defined_vars' => 1, 'set_error_handler' => 1,
    'set_exception_handler' => 1, 'header_register_callback' => 1, 'getmypid' => 1,
    'error_reporting' => 1, 'restore_error_handler' => 1, 'get_class_methods' => 1,
];
const UNSURE_VARIABLES = ['$GLOBALS', '$_ENV', '$_SERVER', '$argv', '$argc'];

/** Code tokens, without comments and layout. */
function code(string $source): array
{
    $all = \PhpToken::tokenize($source);
    return array_values(array_filter($all, fn($t) => !$t->isIgnorable()));
}

/**
 * `<?php return [...];` with texts, numbers and arrays only, such as Laravel's bootstrap/cache lists.
 * It runs nothing, so a runner's name in it is only a name. Never used for a file a fix changes.
 */
function data_only(string $source): bool
{
    $t = code($source);
    if (count($t) < 3 || !$t[0]->is(T_RETURN) || !$t[count($t) - 1]->is(';')) {
        return false;
    }
    foreach (array_slice($t, 1, -1) as $i => $token) {
        $literal = $token->is([T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_DOUBLE_ARROW, T_ARRAY, '[', ']', ',', '-'])
            || ($token->is(T_STRING) && preg_match('/^(?:true|false|null)$/i', $token->text));
        // "(" only as `array (`: anything else could be a call
        $paren = $token->is(')') || ($token->is('(') && $t[$i]->is(T_ARRAY));
        if (!$literal && !$paren) {
            return false;
        }
    }
    return true;
}

/** @return list<array{0: string, 1: string, 2: int}> [why, what, line] */
function hits(string $path, string $source): array
{
    if (preg_match('/\.(?:blade\.php|twig)$/', $path)) {
        return template_hits($source);
    }
    $out = [];
    $t = code($source);
    foreach ($t as $i => $token) {
        $text = $token->text;
        $next = $t[$i + 1] ?? null;
        $before = $t[$i - 1] ?? null;
        $line = $token->line;
        if ($token->is([T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE])) {
            $parts = explode('\\', trim($text, '\\'));
            foreach ($parts as $part) {
                if (preg_match(RUNNER_PART, $part)) {
                    $out[] = ['runner', $text, $line];
                } elseif (preg_match(REFLECTION_PART, $part)) {
                    $out[] = ['reflection', $text, $line];
                }
            }
            $name = strtolower(end($parts));
            if ($name === 'bind' && $before?->is(T_DOUBLE_COLON) && str_ends_with(strtolower($t[$i - 2]->text ?? ''), 'closure')) {
                $out[] = ['reflection', 'Closure::bind', $line];
            } elseif (isset(NEVER[$name]) || preg_match(NEVER_PREFIX, $name)) {
                $out[] = [NEVER[$name] ?? 'settings', $text, $line];
            } elseif (isset(UNSURE[$name])) {
                $out[] = ['unsure', $text, $line];
            }
        } elseif ($token->is([T_EVAL, T_HALT_COMPILER])) {
            $out[] = ['loading', $text, $line];
        } elseif ($token->is([T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, T_DECLARE])) {
            if (!$token->is(T_DECLARE) || strtolower($t[$i + 2]->text ?? '') !== 'strict_types') {
                $out[] = ['unsure', $text, $line];
            }
        } elseif ($token->is([T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE]) && preg_match(TEXT, $text, $m)) {
            $out[] = [stripos($m[0], 'reflection') === 0 ? 'reflection' : 'runner', "the text {$m[0]}", $line];
        } elseif ($token->is(T_CONSTANT_ENCAPSED_STRING) && isset(NEVER[$in = strtolower(trim($text, "'\"\\"))])) {
            $out[] = [NEVER[$in], "the text $in", $line];
        } elseif ($token->is(T_VARIABLE) && in_array($text, UNSURE_VARIABLES, true)) {
            $out[] = ['unsure', $text, $line];
        }
        // Calls and classes named by a value
        if ($next?->is('(') && ($token->is([T_VARIABLE, ')', ']', T_CONSTANT_ENCAPSED_STRING]) || ($token->is('}') && !$before?->is([';', '{', '}'])))
            && !($token->is(T_VARIABLE) && $before?->is([T_FN, T_FUNCTION]))) {
            $out[] = ['unsure', "a call by value: $text(", $line];
        }
        if ($token->is([T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON]) && $next?->is(['{', '$'])) {
            $out[] = ['unsure', "a member by value: {$text}{", $line];
        }
        if ($token->is([T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR]) && $next?->is(T_VARIABLE)) {
            $out[] = ['unsure', "a member by value: {$text}{$next->text}", $line];
        }
        if ($token->is(T_NEW) && $next?->is([T_VARIABLE, '(']) || ($token->is(T_VARIABLE) && $next?->is(T_DOUBLE_COLON))) {
            $out[] = ['unsure', "a class by value: $text {$next->text}", $line];
        }
        if ($token->is('$')) {
            $out[] = ['unsure', 'a variable by value', $line];
        }
    }
    return $out;
}

function template_hits(string $source): array
{
    $out = [];
    $never = implode('|', array_map('preg_quote', array_keys(NEVER)));
    $rules = [
        'runner' => '~\b(?:phpunit|pest|pestphp|autosp|paratest)\b|/proc/|php://(?:fd|filter)~i',
        'reflection' => "~\\breflection\\w*|\\bclosure\\s*::\\s*bind\\b|\\b(?:$never|xdebug_\\w+|posix_\\w+|pcntl_\\w+)\\s*\\(~i",
        'unsure' => '~<\?(?:php|=)|@(?:php|inject)\b|\$\w+\s*\(|\$_?(?:GLOBALS|ENV|SERVER)\b|(?:->|::)\s*(?:\$|\{)'
            . '|\b(?:' . implode('|', array_keys(UNSURE)) . '|source|template_from_string)\s*\(|\bapp\.(?:environment|debug)\b~i',
    ];
    foreach ($rules as $why => $rule) {
        preg_match_all($rule, $source, $all, PREG_OFFSET_CAPTURE);
        foreach ($all[0] as [$text, $at]) {
            $out[] = [$why, $text, 1 + substr_count($source, "\n", 0, $at)];
        }
    }
    return $out;
}
