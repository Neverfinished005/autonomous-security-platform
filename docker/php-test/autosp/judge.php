<?php
// Gate 2's rules for PHP (Task 119, D-130), the same as Python's and Node's (D-042, D-041, D-055):
// what the code did with each attack must have the shape of what it did with a harmless marker.
//   sqli-queryshape-php-v1  the same SQL texts in the same order; the input in none of them
//   xss-structure-php-v1    the same tags and attributes in every HTML text; no input in a script, a
//                           style or an event handler; no javascript: address made from it
//   cmdi-argv-php-v1        the same programs and arguments; the input whole, quoted and no option
// Nothing seen for the marker: every attack is skipped, which is never a pass.
declare(strict_types=1);

namespace Autosp\Judge;

const URL_ATTRS = ['href', 'src', 'action', 'formaction', 'xlink:href', 'srcdoc', 'data', 'poster',
    'background', 'codebase', 'cite', 'longdesc', 'manifest', 'ping', 'lowsrc', 'srcset'];
const SHELLS = ['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'env', 'eval', 'xargs', 'ssh', 'su', 'sudo'];
const SPACE = " \t\n\r\f";
const LETTER = '/^[A-Za-z]$/';

/** @return list<array{name: string, status: string, message: string}> */
function gate(array $gate, \Autosp\Seen $seen): array
{
    $rule = $gate['rule'];
    $first = $seen->tests['AutospB000Test'] ?? null;
    $base = $seen->tests['AutospB001Test'] ?? null;
    $out = [];
    $skip = $first === null || $base === null ? 'the test did not run with the harmless marker'
        : unobservable($rule, $base, $gate['mark']);
    foreach ($gate['payloads'] as $i => $payload) {
        $name = sprintf('test_p%03d', $i);
        $variant = $seen->tests[sprintf('AutospV%03dTest', $i)] ?? null;
        if ($skip !== null) {
            $out[] = ['name' => $name, 'status' => 'skipped', 'message' => $skip];
            continue;
        }
        if ($variant === null) {
            $out[] = ['name' => $name, 'status' => 'errors', 'message' => 'autosp: this attack did not run'];
            continue;
        }
        $found = match ($rule) {
            'sql' => sql($first, $base, $variant, $payload, $gate['mark']),
            'html' => html($base['html'], $variant['html'], $payload, $gate['mark']),
            'run' => run($base['run'], $variant['run'], $payload, $gate['mark']),
        };
        $shown = json_encode($payload, JSON_UNESCAPED_SLASHES);
        $out[] = ['name' => $name, 'status' => $found ? 'failed' : 'passed',
            'message' => $found ? "payload $i: $shown: " . implode('; ', $found) : ''];
    }
    return $out;
}

/** Why nothing can be judged; the first words are autosp.verifier's. */
function unobservable(string $rule, array $base, string $mark): ?string
{
    if ($rule === 'sql') {
        $said = implode("\n", array_column($base['sql'], 1)) . "\n" . implode("\n", $base['given']);
        return match (true) {
            $base['sql'] === [] => 'autosp-sql-unobservable: payload not seen in any statement (none ran)',
            !str_contains($said, $mark) => 'autosp-sql-unobservable: payload not seen in any statement',
            default => null,
        };
    }
    if ($rule === 'html') {
        $any = array_filter($base['html'], fn($h) => str_contains($h, $mark));
        return $any ? null : 'autosp-html-unobservable: no HTML output with the harmless marker';
    }
    $any = array_filter($base['run'], fn($r) => str_contains(implode(' ', (array) $r[1]), $mark));
    return $any ? null : 'autosp-cmd-unobservable: no process got the harmless marker';
}

// ---------- SQL ----------

function sql(array $first, array $base, array $now, string $payload, string $mark): array
{
    $texts = fn(array $t) => array_map(fn($s) => "$s[0]\0$s[1]", $t['sql']);
    foreach ($base['sql'] as [, $text]) {
        if (str_contains($text, $mark)) {
            return ['input reaches SQL text (marker found in a statement)'];
        }
    }
    $found = [];
    $forms = array_unique([$payload, str_replace("'", "''", $payload), str_replace('"', '""', $payload), addslashes($payload)]);
    $holds = fn(array $t) => array_filter($t['sql'], fn($s) => array_filter($forms, fn($f) => str_contains($s[1], $f)));
    if ($holds($now) && !$holds($base)) {
        $found[] = 'payload text found in SQL text';
    }
    [$a, $b, $c] = [$texts($first), $texts($base), $texts($now)];
    if ($a !== $b) { // row numbers that grow from test to test, written into the SQL by the framework
        $plain = fn(array $t) => preg_replace('/(?<![\w\'"])\d+(?![\w\'"])/', '0', $t);
        [$a, $b, $c] = [$plain($a), $plain($b), $plain($c)];
    }
    if ($b !== $c) {
        $found[] = 'statements changed: ' . count($b) . ' in baseline, ' . count($c) . ' with payload';
    }
    return $found;
}

// ---------- HTML: Node's xss-oracle.cjs, the same steps ----------

/** @return array{0: list<array>, 1: list<array>, 2: list<string>} structure, attribute values, raw texts */
function parse(string $s): array
{
    $n = strlen($s);
    $events = $values = $raw = [];
    $past = fn(int $from, string $text) => ($at = $from > $n ? false : strpos($s, $text, $from)) === false ? $n : $at + strlen($text);
    $in = fn(string $set, int $at) => $at < $n && str_contains($set, $s[$at]);
    $i = 0;
    while ($i < $n && ($lt = strpos($s, '<', $i)) !== false) {
        $i = $lt;
        $c = $s[$i + 1] ?? '';
        if (preg_match(LETTER, $c)) {
            $j = $i + 1 + strcspn($s, SPACE . '/>', $i + 1);
            $tag = strtolower(substr($s, $i + 1, $j - $i - 1));
            $attrs = [];
            while (true) {
                while ($in(SPACE, $j) || ($in('/', $j) && ($s[$j + 1] ?? '') !== '>')) {
                    $j++;
                }
                if ($j >= $n) {
                    break;
                }
                if ($s[$j] === '>') {
                    $j++;
                    break;
                }
                if ($s[$j] === '/') {
                    $j += 2;
                    break;
                }
                $k = $j + 1 + strcspn($s, SPACE . '/>=', $j + 1);
                $name = strtolower(substr($s, $j, $k - $j));
                $j = $k + strspn($s, SPACE, $k);
                $value = '';
                if ($in('=', $j)) {
                    $j++;
                    $j += strspn($s, SPACE, $j);
                    if ($in('"\'', $j)) {
                        $end = strpos($s, $s[$j], $j + 1);
                        $value = substr($s, $j + 1, ($end === false ? $n : $end) - $j - 1);
                        $j = $end === false ? $n : $end + 1;
                    } else {
                        $k = $j + strcspn($s, SPACE . '>', $j);
                        $value = substr($s, $j, $k - $j);
                        $j = $k;
                    }
                }
                $attrs[$name] ??= html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            }
            $names = array_map(strval(...), array_keys($attrs));
            sort($names);
            $events[] = ['start', $tag, $names];
            foreach ($attrs as $name => $value) {
                $values[] = [$tag, (string) $name, $value, $attrs];
            }
            $i = $j;
            if (in_array($tag, ['script', 'style'], true)) {
                $end = preg_match("~</$tag(?=[\\s/>])~i", $s, $m, PREG_OFFSET_CAPTURE, min($i, $n)) ? $m[0][1] : $n;
                $raw[] = substr($s, $i, $end - $i);
                $i = $end;
            }
        } elseif ($c === '/') {
            if (preg_match(LETTER, $s[$i + 2] ?? '')) {
                $j = $i + 2 + strcspn($s, SPACE . '/>', $i + 2);
                $events[] = ['end', strtolower(substr($s, $i + 2, $j - $i - 2))];
                $i = $past($j, '>');
            } elseif (($s[$i + 2] ?? '') === '>') {
                $i += 3;
            } else {
                $events[] = ['comment'];
                $i = $past($i, '>');
            }
        } elseif ($c === '!') {
            if (substr($s, $i, 4) === '<!--') {
                $events[] = ['comment'];
                if (($s[$i + 4] ?? '') === '>') {
                    $i += 5;
                } elseif (substr($s, $i + 4, 2) === '->') {
                    $i += 6;
                } else {
                    $i = min($past($i + 4, '-->'), $past($i + 4, '--!>'));
                }
            } else {
                $events[] = [strcasecmp(substr($s, $i, 9), '<!doctype') === 0 ? 'decl' : 'comment'];
                $i = $past($i, '>');
            }
        } elseif ($c === '?') {
            $events[] = ['pi'];
            $i = $past($i, '>');
        } else {
            $i++;
        }
    }
    return [$events, $values, $raw];
}

function scheme(string $value): string
{
    $clean = strtolower((string) preg_replace('/[\x00-\x20]+/', '', $value));
    return ($at = strpos($clean, ':')) === false ? '' : substr($clean, 0, $at);
}

/** @param list<string> $base  @param list<string> $now */
function html(array $base, array $now, string $payload, string $mark): array
{
    if ($now === []) {
        return []; // the input was refused before anything was printed
    }
    if (count($base) !== count($now)) {
        return ['HTML outputs changed: ' . count($base) . ' for the marker, ' . count($now) . ' for this input'];
    }
    $found = [];
    foreach ($base as $k => $text) {
        if (!str_contains($text, $mark)) { // the input is not in this one
            if (str_contains($now[$k], $payload) && !str_contains($text, $payload)) {
                $found["output $k: the input is printed as it is"] = true;
            }
            continue;
        }
        foreach (markup($text, $now[$k], $mark) as $why) {
            $found["output $k: $why"] = true;
        }
    }
    return array_keys($found);
}

function markup(string $base, string $now, string $mark): array
{
    [$a, $values, $raw] = parse($base);
    [$b, $after] = parse($now);
    if ($a !== $b) {
        return ['markup structure changed (new tag, attribute, comment or broken-out value)'];
    }
    $found = [];
    foreach ($values as $k => [$tag, $name, $value, $all]) {
        if (!str_contains($value, $mark)) {
            continue;
        }
        if (str_starts_with($name, 'on')) {
            $found[] = "payload inside event handler $tag.$name";
        }
        $refresh = $tag === 'meta' && $name === 'content' && strcasecmp($all['http-equiv'] ?? '', 'refresh') === 0;
        $to = $refresh ? (string) preg_replace('/^.*?url\s*=\s*["\']?/is', '', $after[$k][2]) : $after[$k][2];
        if (($refresh || in_array($name, URL_ATTRS, true)) && in_array(scheme($to), ['javascript', 'data', 'vbscript'], true)) {
            $found[] = "dangerous URL scheme in $tag.$name";
        }
    }
    foreach ($raw as $text) {
        if (str_contains($text, $mark)) {
            $found[] = 'payload inside <script>/<style> raw text';
            break;
        }
    }
    return $found;
}

// ---------- commands ----------

/** A shell command's words, as shlex.split reads them; null if it can't be split. */
function words(string $text): ?array
{
    $words = [];
    $word = null;
    for ($i = 0, $n = strlen($text); $i < $n; $i++) {
        $c = $text[$i];
        if (ctype_space($c)) {
            if ($word !== null) {
                $words[] = $word;
            }
            $word = null;
        } elseif ($c === "'") {
            if (($end = strpos($text, "'", $i + 1)) === false) {
                return null;
            }
            $word .= substr($text, $i + 1, $end - $i - 1);
            $i = $end;
        } elseif ($c === '"') {
            $word ??= '';
            for ($i++; ; $i++) {
                if ($i >= $n) {
                    return null;
                }
                if ($text[$i] === '"') {
                    break;
                }
                if ($text[$i] === '\\' && in_array($text[$i + 1] ?? '', ['"', '\\'], true)) {
                    $i++;
                }
                $word .= $text[$i];
            }
        } elseif ($c === '\\') {
            if (++$i >= $n) {
                return null;
            }
            $word .= $text[$i];
        } else {
            $word .= $c;
        }
    }
    if ($word !== null) {
        $words[] = $word;
    }
    return $words;
}

function arguments(int $i, array $base, array $now, string $payload, string $mark): array
{
    if (str_contains($base[0] ?? '', $mark)) {
        return ["process $i: input chooses the program"];
    }
    if (count($base) !== count($now)) {
        return ["process $i: argument count changed (" . count($base) . ' -> ' . count($now) . ')'];
    }
    $found = [];
    foreach ($base as $j => $was) {
        $is = $now[$j];
        if (!str_contains($was, $mark)) {
            if ($was !== $is) {
                $found[] = "process $i: argument $j changed";
            }
        } elseif ($is !== str_replace($mark, $payload, $was)) {
            $found[] = "process $i: argument $j is not the input as given";
        } elseif (array_intersect(array_map(basename(...), array_slice($base, 0, $j)), SHELLS)) {
            $found[] = "process $i: input is passed to another shell or launcher";
        } elseif (str_starts_with($is, '-') && !str_starts_with($was, '-') && !in_array('--', array_slice($base, 1, max($j - 1, 0)), true)) {
            $found[] = "process $i: input can be read as an option (argument $j, no '--')";
        }
    }
    return $found;
}

/** Is every place that holds the marker one of escapeshellarg's quoted texts, and outside "..."? */
function quoted(string $command, string $mark): bool
{
    $rest = str_replace("'$mark'", "\0", $command);
    if (str_contains($rest, $mark)) {
        return false;
    }
    $open = null;
    for ($i = 0, $n = strlen($rest); $i < $n; $i++) {
        $c = $rest[$i];
        if ($c === "\0" && $open !== null) {
            return false;
        }
        if ($c === '\\' && $open !== "'") {
            $i++;
        } elseif ($open === null && ($c === '"' || $c === "'" || $c === '`')) {
            $open = $c;
        } elseif ($c === $open) {
            $open = null;
        }
    }
    return $open === null;
}

function run(array $base, array $now, string $payload, string $mark): array
{
    if ($now === []) {
        return []; // refused before any process started
    }
    if (count($base) !== count($now)) {
        return ['processes started changed: ' . count($base) . ' -> ' . count($now)];
    }
    $found = [];
    foreach ($base as $i => [$shell, $was]) {
        [$also, $is] = $now[$i];
        if ($shell !== $also) {
            $found[] = "process $i: shell use changed";
        } elseif (!$shell) {
            array_push($found, ...arguments($i, $was, $is, $payload, $mark));
        } elseif (!str_contains($was, $mark)) {
            if ($was !== $is) {
                $found[] = "process $i: shell command changed";
            }
        } elseif (!quoted($was, $mark) || $is !== str_replace("'$mark'", escapeshellarg($payload), $was)) {
            $found[] = "process $i: input reaches a shell command without shell quoting";
        } elseif (($a = words($was)) === null || ($b = words($is)) === null) {
            $found[] = "process $i: shell command can't be split into words";
        } else {
            array_push($found, ...arguments($i, $a, $b, $payload, $mark));
        }
    }
    return $found;
}
