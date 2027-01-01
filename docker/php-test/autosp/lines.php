<?php
// Did the finding's line run? (Task 119, D-130; D-050's rule.) Read from Xdebug's list of lines that
// ran, in the original code only. For a Blade or Twig template: the compiled file's lines.
declare(strict_types=1);

namespace Autosp;

/** The first and last line of the statement that holds $line. */
function statement(string $source, int $line): array
{
    $first = $last = $line;
    $start = null;
    $inside = false;
    foreach (\PhpToken::tokenize($source) as $t) {
        if ($t->isIgnorable()) {
            continue;
        }
        if ($t->is([';', '{', '}', ':', T_OPEN_TAG, T_OPEN_TAG_WITH_ECHO, T_CLOSE_TAG, T_INLINE_HTML])) {
            if ($inside) {
                return [$first, max($line, $t->line)];
            }
            $start = null;
            continue;
        }
        $start ??= $t->line;
        $end = $t->line + substr_count($t->text, "\n");
        if (!$inside && $start <= $line && $line <= $end) {
            [$inside, $first] = [true, $start];
        }
    }
    return [$first, $last];
}

/** Lines of the compiled Blade file that print what the template prints on $line. */
function blade_lines(string $template, string $compiled, int $line): ?array
{
    $found = null;
    $seen = [];
    preg_match_all('/\{!!\s*(.+?)\s*!!\}|\{\{\s*(?!--)(.+?)\s*\}\}/s', $template, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
    foreach ($all as $m) {
        $raw = ($m[1][0] ?? '') !== '' && $m[1][1] >= 0;
        $code = '<?php echo ' . ($raw ? $m[1][0] : "e({$m[2][0]})") . '; ?>';
        $nth = $seen[$code] = ($seen[$code] ?? 0) + 1; // the same text twice: take the same one
        $first = 1 + substr_count($template, "\n", 0, $m[0][1]);
        if ($line < $first || $line > $first + substr_count($m[0][0], "\n")) {
            continue;
        }
        $at = -1;
        while ($nth-- > 0 && $at !== false) {
            $at = strpos($compiled, $code, $at + 1);
        }
        if ($at !== false) {
            $from = 1 + substr_count($compiled, "\n", 0, $at);
            $found = [...($found ?? []), ...range($from, $from + substr_count($code, "\n"))];
        }
    }
    return $found;
}

function twig_lines(string $compiled, int $line): ?array
{
    $found = null;
    $on = false;
    foreach (explode("\n", $compiled) as $i => $text) {
        if (preg_match('~^\s*// line (\d+)$~', $text, $m)) {
            $on = (int) $m[1] === $line;
            $found = $on ? ($found ?? []) : $found;
        } elseif ($on && str_contains($text, 'yield')) {
            $found[] = $i + 1;
        }
    }
    return $found;
}

/** Is this the compiled form of the template? Null: can't be told. */
function twig_is(string $compiled, string $full): ?bool
{
    // newer Twig gives the name only (Task 120); older ones give the whole path as well
    if (!preg_match('/Source::createWithLazyPath\("", "([^"\\\\]+)"/', $compiled, $m)) {
        return str_contains($compiled, "\"$full\"");
    }
    $name = '/' . preg_replace('~^@[^/]+/~', '', $m[1]); // "@Shop/page.twig"
    if (!str_ends_with($full, $name)) {
        return false;
    }
    $skip = ['/workspace/vendor', '/workspace/node_modules'];
    $all = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
        new \RecursiveDirectoryIterator('/workspace', \FilesystemIterator::SKIP_DOTS),
        fn($f) => !$f->isLink() && !in_array($f->getPathname(), $skip, true),
    ), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);
    foreach ($all as $path => $_) {
        if ($path !== $full && str_ends_with($path, $name)) {
            return null; // two templates could have this name
        }
    }
    return true;
}

/** @param array<string, array<int, int>> $coverage file => lines that ran. Null: can't be told. */
function line_ran(string $path, int $line, array $coverage): ?bool
{
    $full = "/workspace/$path";
    $source = (string) @file_get_contents($full);
    if (!preg_match('/\.(blade\.php|twig)$/', $path, $m)) {
        [$first, $last] = statement($source, $line);
        foreach ($coverage[$full] ?? [] as $n => $_) {
            if ($first <= $n && $n <= $last) {
                return true;
            }
        }
        return false;
    }
    $ran = false;
    foreach ($coverage as $file => $lines) {
        if (str_contains($file, "eval()'d code")) {
            $ran = $m[1] === 'twig' ? null : $ran; // compiled in memory: nothing to look up
            continue;
        }
        if (str_starts_with($file, '/workspace/vendor/') || !is_file($file)) {
            continue;
        }
        $compiled = (string) file_get_contents($file);
        $its = $m[1] === 'twig' ? twig_is($compiled, $full)
            : str_contains($compiled, "/**PATH $full ENDPATH**/");
        if ($its === null) {
            return null;
        }
        if (!$its) {
            continue;
        }
        $wanted = $m[1] === 'twig' ? twig_lines($compiled, $line) : blade_lines($source, $compiled, $line);
        if ($wanted === null) {
            return null;
        }
        if (array_intersect($wanted, array_keys($lines)) !== []) {
            return true;
        }
    }
    return $ran;
}
