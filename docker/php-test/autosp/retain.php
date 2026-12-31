<?php
// Task 120 part 4 (D-137): RED's verified test, written as a file of the repo's own suite. Reads
// /workspace/red.php and /workspace/name.txt and runs nothing. One JSON object on stdout:
//   {"class": the same class, named after its new file; "pest": the same test in Pest's form, or
//    null with "why" when it can't be rewritten without a doubt; "error": why there is neither}
// autosp runs what it offers, and a Pest form also on the code before the fix, where it must fail.
declare(strict_types=1);

require __DIR__ . '/own.php';

spl_autoload_register(function (string $class): void {
    if (str_starts_with($class, 'PhpParser\\')) {
        require __DIR__ . '/parser/' . strtr($class, '\\', '/') . '.php';
    }
});

use PhpParser\Node;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;

final class NotPlain extends Exception {}

function same(?Node $name, string $want): bool
{
    return $name instanceof Node\Name && strtolower($name->toString()) === $want;
}

/** The class as Pest tests. Only a class of plain test methods and the one attack constant. */
function pest(string $source): string
{
    $tree = (new PhpParser\ParserFactory())->createForHostVersion()->parse($source);
    $names = new PhpParser\NodeTraverser(new PhpParser\NodeVisitor\NameResolver(null, ['replaceNodes' => false]));
    $tree = $names->traverse($tree);
    $find = new NodeFinder();
    $text = fn(Node $n) => substr($source, $n->getStartFilePos(), $n->getEndFilePos() - $n->getStartFilePos() + 1);
    $imports = [];
    foreach ($find->find($tree, fn($n) => $n instanceof Stmt\Use_ || $n instanceof Stmt\GroupUse) as $use) {
        $imports[] = $text($use);
    }
    if ($find->findFirst($tree, fn($n) => $n instanceof Stmt\Namespace_) !== null) {
        $space = $find->findFirstInstanceOf($tree, Stmt\Namespace_::class)->name?->toString();
    }
    [$class] = $find->findInstanceOf($tree, Stmt\Class_::class);
    $base = $class->extends?->getAttribute('resolvedName')?->toString() ?? '';
    $attack = null;
    $tests = $with = [];
    foreach ($class->stmts as $member) {
        if ($member instanceof Stmt\ClassConst && count($member->consts) === 1
            && $member->consts[0]->name->toString() === 'PAYLOAD') {
            $attack = $text($member->consts[0]->value);
        } elseif ($member instanceof Stmt\TraitUse && $member->adaptations === []) {
            foreach ($member->traits as $trait) {
                $with[] = $trait->getAttribute('resolvedName')->toString();
            }
        } elseif ($member instanceof Stmt\ClassMethod && $member->isPublic() && !$member->isStatic()
            && $member->params === [] && $member->attrGroups === [] && $member->stmts !== null
            && preg_match('/^test[A-Z_]/', $member->name->toString())
            && !str_contains((string) $member->getDocComment(), '@')) {
            $tests[] = $member;
        } else {
            throw new NotPlain('the class has more than plain test methods');
        }
    }
    if ($attack === null || $tests === [] || $class->implements !== [] || $class->attrGroups !== []) {
        throw new NotPlain('the class has more than plain test methods');
    }
    $code = '';
    foreach ($tests as $method) {
        $changes = []; // start => [length, text]
        foreach ($find->find($method->stmts, fn() => true) as $n) {
            $at = $n->getStartFilePos();
            if ($n instanceof Node\Scalar\MagicConst) {
                throw new NotPlain('the test uses ' . $text($n));
            }
            if ($n instanceof Node\Expr\ClassConstFetch && (same($n->class, 'self') || same($n->class, 'static'))
                && $n->name instanceof Node\Identifier && $n->name->toString() === 'PAYLOAD') {
                $changes[$at] = [strlen($text($n)), $attack];
            } elseif ($n instanceof Node\Expr\StaticCall && (same($n->class, 'self') || same($n->class, 'static'))
                && $n->name instanceof Node\Identifier && str_starts_with($n->name->toString(), 'assert')) {
                $changes[$at] = [$n->name->getStartFilePos() - $at, '$this->'];
            }
        }
        foreach ($find->findInstanceOf($method->stmts, Node\Name::class) as $n) {
            if (in_array(strtolower($n->toString()), ['self', 'static', 'parent'], true)
                && !isset($changes[$n->getStartFilePos()])) {
                throw new NotPlain('the test uses its own class');
            }
        }
        $from = strpos($source, '{', max($method->name->getEndFilePos(), $method->returnType?->getEndFilePos() ?? 0)) + 1;
        $body = substr($source, $from, $method->getEndFilePos() - $from);
        krsort($changes);
        foreach ($changes as $at => [$length, $new]) {
            $body = substr_replace($body, $new, $at - $from, $length);
        }
        if ($find->findFirst($method->stmts, fn($n) => $n instanceof Node\Scalar\String_
            && str_contains($text($n), "\n") || $n instanceof Node\InterpolatedStringPart) === null) {
            $body = preg_replace('/^(?: {4}|\t)/m', '', $body); // no text spans lines: safe to move left
        }
        $words = preg_replace(['/^test_?/', '/_+/', '/(?<=[a-z0-9])(?=[A-Z])/'], ['', ' ', ' '], $method->name->toString());
        $code .= "\ntest('" . strtolower(trim($words)) . "', function () {" . rtrim($body) . "\n});\n";
    }
    $out = isset($space) ? "namespace $space;\n\n" : '';
    $out .= $imports === [] ? '' : implode("\n", $imports) . "\n";
    if (strtolower($base) !== 'phpunit\framework\testcase') {
        array_unshift($with, $base);
    }
    if ($with !== []) {
        $out .= "\nuses(" . implode(', ', array_map(fn($c) => "\\$c::class", $with)) . ");\n";
    }
    return "<?php\n\n$out$code";
}

$name = trim((string) file_get_contents('/workspace/name.txt'));
$source = (string) file_get_contents('/workspace/red.php');
$made = \Autosp\Own\renamed($source, $name);
$out = ['class' => null, 'pest' => null, 'why' => '', 'error' => null];
if (is_string($made)) {
    $out['error'] = $made;
} else {
    $out['class'] = $made[0];
    try {
        $out['pest'] = pest($source);
    } catch (Throwable $e) {
        $out['why'] = $e instanceof NotPlain ? $e->getMessage() : 'it could not be read';
    }
}
echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
