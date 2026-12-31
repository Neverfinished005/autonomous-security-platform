<?php
// Reads files for autosp.php.guard and runs none of them (Task 119, D-130). /workspace/list.json
// names them: [{"file": "0", "path": "app/A.php", "tokens": true}]. One JSON object on stdout.
declare(strict_types=1);

require __DIR__ . '/code.php';

$out = [];
foreach (json_decode((string) file_get_contents('/workspace/list.json'), true, 8, JSON_THROW_ON_ERROR) as $f) {
    $source = (string) file_get_contents("/workspace/files/{$f['file']}");
    $one = ['hits' => \Autosp\hits($f['path'], $source), 'error' => null, 'data' => \Autosp\data_only($source)];
    if ($f['tokens'] && !preg_match('/\.(?:blade\.php|twig)$/', $f['path'])) {
        try {
            \PhpToken::tokenize($source, TOKEN_PARSE);
        } catch (ParseError $e) {
            $one['error'] = "{$e->getMessage()} on line {$e->getLine()}";
        }
        $one['tokens'] = array_map(
            fn($t) => [$t->getTokenName() ?? $t->text, $t->text, $t->line],
            \Autosp\code($source),
        );
    }
    $out[$f['file']] = $one;
}
echo json_encode((object) $out, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
