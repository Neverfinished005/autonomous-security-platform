<?php
// Task 120 part 2 (D-135): follows request values through a PHP repo's functions, files and pages.
// Usage: php flow.php <folder> <files.json> <scan|strict> <part> <parts>. The repo's files are read and parsed
// with the pinned nikic/php-parser; none of them is loaded or run. Answer: one JSON object.
declare(strict_types=1);

namespace Autosp\Flow;

const SECONDS = 260;

spl_autoload_register(function (string $class): void {
    if (str_starts_with($class, 'PhpParser\\')) {
        require __DIR__ . '/parser/' . strtr($class, '\\', '/') . '.php';
    }
});
foreach (['values', 'names', 'index', 'pages', 'engine'] as $part) {
    require __DIR__ . "/flow/$part.php";
}

[, $root, $list, $mode, $part, $parts] = $argv;
$files = json_decode(file_get_contents($list), true, 4, JSON_THROW_ON_ERROR);
$deadline = microtime(true) + SECONDS;
$index = new Index($root, $files);
$engine = new Engine($index, $deadline, $mode === 'strict', (int) $part, (int) $parts);
$engine->run();
$by = fn($a, $b) => [$a['file'], $a['line'], $a['cwe'] ?? ''] <=> [$b['file'], $b['line'], $b['cwe'] ?? ''];
$found = []; // one per place and class: the surer one, then the shorter path
foreach ($engine->findings as $f) {
    $key = "{$f['cwe']}|{$f['file']}|{$f['line']}";
    $old = $found[$key] ?? null;
    if ($old === null || [$f['weak'] !== '', count($f['path'])] < [$old['weak'] !== '', count($old['path'])]) {
        $found[$key] = $f;
    }
}
foreach ($found as &$f) { // the line's own text: a fix moves its number
    $line = explode("\n", $index->text[$f['file']] ?? '')[$f['line'] - 1] ?? '';
    $f['code'] = substr(preg_replace('/\s+/', ' ', trim($line)), 0, 300);
}
unset($f);
$out = [
    'autosp' => 'flow/1',
    'files' => count($files),
    'functions' => $engine->functions,
    'findings' => array_values($found),
    'places' => array_values($engine->places),
    'numbers' => $engine->numbers ?: new \stdClass(),
    'gaps' => array_values($engine->gaps),
    'errors' => $index->errors,
    'stopped' => $engine->stopped,
    'more_gaps' => $engine->moreGaps,
];
foreach (['findings', 'places', 'gaps'] as $k) {
    usort($out[$k], $by);
}
echo json_encode($out, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES), "\n";
