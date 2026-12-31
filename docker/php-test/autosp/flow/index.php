<?php
// Task 120 part 2 (D-135): the repo's own functions, classes and pages by name. Read, never loaded.
declare(strict_types=1);

namespace Autosp\Flow;

use PhpParser\Node;
use PhpParser\Node\Stmt;

final class ClassInfo
{
    /** @var array<string, Stmt\ClassMethod> by lower-case name */
    public array $methods = [];
    /** @var list<string> */
    public array $parents = []; // parent class, traits
    /** @var list<string> */
    public array $interfaces = [];
    /** @var array<string, Node|string|null> declared type, or a class name from a comment */
    public array $props = [];
    /** @var array<string, Node\Expr|null> */
    public array $defaults = [];
    /** @var array<string, Node\Expr> */
    public array $consts = [];
    public bool $abstract = false;

    public function __construct(public string $name, public string $file)
    {
    }
}

final class Index
{
    /** @var array<string, ClassInfo> by lower-case name */
    public array $classes = [];
    /** @var array<string, array{0: Stmt\Function_, 1: string}> */
    public array $functions = [];
    /** @var array<string, list<Stmt>> */
    public array $code = [];
    /** @var array<string, string> source of every file */
    public array $text = [];
    /** @var array<string, string> templates rewritten as PHP */
    public array $compiled = [];
    /** @var array<string, list<string>> files by their last path part, lower-case */
    private array $byName = [];
    /** @var array<string, list<string>> interface or class => the repo's classes under it */
    private array $under = [];
    /** @var array<string, bool> "class::method" named in a route list */
    public array $routed = [];
    /** @var array<string, bool> function and method names some file calls */
    public array $named = [];
    /** @var list<array{file: string, error: string}> */
    public array $errors = [];
    /** @var array<string, \PhpParser\Parser> */
    private array $parsers = [];

    /** @param list<string> $files */
    public function __construct(private string $root, array $files)
    {
        foreach ($files as $file) {
            $this->byName[strtolower(basename($file))][] = $file;
            $source = file_get_contents("$root/$file");
            if ($source === false) {
                $this->errors[] = ['file' => $file, 'error' => 'not read'];
                continue;
            }
            $this->text[$file] = $source;
            if (preg_match_all('/(?:->|::|(?<![\w>:$]))(\w+)\s*\(/', preg_replace('/\bfunction\s+&?\w+/', '', $source) ?? $source, $m)) {
                foreach ($m[1] as $name) {
                    $this->named[strtolower($name)] = true;
                }
            }
            if (self::kind($file) !== 'php') {
                continue;
            }
            try {
                $this->code[$file] = $this->parse($source);
            } catch (\PhpParser\Error $e) {
                $this->errors[] = ['file' => $file, 'error' => $e->getMessage()];
                continue;
            }
            $this->collect($this->code[$file], $file);
            $this->routes($source);
        }
        foreach ($this->classes as $info) {
            foreach ([...$info->parents, ...$info->interfaces] as $over) {
                $this->under[strtolower($over)][] = $info->name;
            }
        }
    }

    public static function kind(string $file): string
    {
        return str_ends_with($file, '.blade.php') ? 'blade' : (str_ends_with($file, '.twig') ? 'twig' : 'php');
    }

    /** @return list<Stmt> */
    public function parse(string $source): array
    {
        $first = null;
        foreach (['new', '7.4'] as $version) { // old code: names that became keywords
            $said = new \PhpParser\ErrorHandler\Collecting();
            $this->parsers[$version] ??= $version === 'new'
                ? (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()
                : (new \PhpParser\ParserFactory())->createForVersion(\PhpParser\PhpVersion::fromString($version));
            try {
                $code = $this->parsers[$version]->parse($source, $said) ?? [];
                foreach ($said->getErrors() as $e) {
                    if (!str_starts_with($e->getRawMessage(), 'Unterminated comment')) { // PHP itself allows it
                        throw $e;
                    }
                }
                $names = new \PhpParser\NodeTraverser(new \PhpParser\NodeVisitor\NameResolver());
                return $names->traverse($code);
            } catch (\PhpParser\Error $e) {
                $first ??= $e;
            }
        }
        throw $first;
    }

    private function collect(array $code, string $file): void
    {
        foreach ($code as $s) {
            if ($s instanceof Stmt\Function_) {
                $this->functions[strtolower($s->namespacedName->toString())] ??= [$s, $file];
            } elseif ($s instanceof Stmt\ClassLike && $s->namespacedName !== null) {
                $this->addClass($s, $file);
            }
            foreach (['stmts', 'else', 'elseifs'] as $inner) { // if (!function_exists('e')) { function e() ... }
                if (!$s instanceof Stmt\Function_ && !$s instanceof Stmt\ClassLike && isset($s->$inner)) {
                    $this->collect(is_array($s->$inner) ? $s->$inner : [$s->$inner], $file);
                }
            }
        }
    }

    private function addClass(Stmt\ClassLike $s, string $file): void
    {
        $info = new ClassInfo($s->namespacedName->toString(), $file);
        $this->classes[strtolower($info->name)] ??= $info;
        $info->abstract = $s instanceof Stmt\Interface_ || ($s instanceof Stmt\Class_ && $s->isAbstract());
        if ($s instanceof Stmt\Class_ && $s->extends) {
            $info->parents[] = $s->extends->toString();
        }
        $over = $s instanceof Stmt\Interface_ ? $s->extends : ($s->implements ?? []);
        $info->interfaces = array_map(fn($n) => $n->toString(), $over);
        $doc = (string) $s->getDocComment()?->getText();
        if (preg_match_all('/@property(?:-read|-write)?\s+(\S+)\s+\$(\w+)/', $doc, $m, PREG_SET_ORDER)) {
            foreach ($m as [, $type, $name]) {
                $info->props[$name] = $this->docType($type, $info->name);
            }
        }
        foreach ($s->stmts as $x) {
            if ($x instanceof Stmt\ClassMethod) {
                $info->methods[$x->name->toLowerString()] = $x;
                foreach ($x->name->toLowerString() === '__construct' ? $x->params : [] as $p) {
                    if ($p->flags !== 0 && is_string($p->var->name ?? null)) {
                        $info->props[$p->var->name] = $p->type;
                    }
                }
            } elseif ($x instanceof Stmt\TraitUse) {
                foreach ($x->traits as $t) {
                    $info->parents[] = $t->toString();
                }
            } elseif ($x instanceof Stmt\Property) {
                $doc = (string) $x->getDocComment()?->getText();
                $type = $x->type ?? (preg_match('/@var\s+(\S+)/', $doc, $m) ? $this->docType($m[1], $info->name) : null);
                foreach ($x->props as $p) {
                    $info->props[$p->name->toString()] = $type;
                    $info->defaults[$p->name->toString()] = $p->default;
                }
            } elseif ($x instanceof Stmt\ClassConst) {
                foreach ($x->consts as $c) {
                    $info->consts[$c->name->toString()] = $c->value;
                }
            }
        }
    }

    /** A class name from a comment: full, or in the same namespace. */
    public function docType(string $type, string $near): ?string
    {
        foreach (explode('|', trim($type, '?()')) as $one) {
            if (in_array(strtolower($one), ['int', 'integer', 'float', 'bool', 'boolean'], true)) {
                return strtolower($one);
            }
            if (preg_match('/^\\\\?[A-Z]\w*(?:\\\\\w+)*$/', $one)) {
                return str_contains($one, '\\') ? ltrim($one, '\\')
                    : (str_contains($near, '\\') ? substr($near, 0, strrpos($near, '\\') + 1) . $one : $one);
            }
        }
        return null;
    }

    private function routes(string $source): void
    {
        if (!str_contains($source, 'Route::') && !str_contains($source, '->map(') && !str_contains($source, 'outer')) {
            return;
        }
        preg_match_all('/\b(\w+)::class\s*,\s*[\'"](\w+)[\'"]|[\'"](?:[\w\\\\]*\\\\)?(\w+)(?:@|::)(\w+)[\'"]/', $source, $m, PREG_SET_ORDER);
        foreach ($m as $x) {
            $this->routed[strtolower(($x[1] ?: $x[3]) . '::' . ($x[2] ?: $x[4]))] = true;
        }
        preg_match_all('/\b(?:apiR|r)esource\(\s*[^,]+,\s*\\\\?(?:\w+\\\\)*(\w+)::class/', $source, $m);
        foreach ($m[1] as $class) {
            foreach (['index', 'show', 'edit', 'update', 'destroy'] as $action) {
                $this->routed[strtolower("$class::$action")] = true;
            }
        }
    }

    public function class(?string $name): ?ClassInfo
    {
        return $name === null ? null : $this->classes[strtolower(ltrim($name, '\\'))] ?? null;
    }

    /** @return array{0: Stmt\ClassMethod, 1: ClassInfo}|null */
    public function method(?string $class, string $name, int $depth = 0): ?array
    {
        $info = $this->class($class);
        if ($info === null || $depth > 12) {
            return null;
        }
        $found = $info->methods[strtolower($name)] ?? null;
        if ($found !== null) {
            return [$found, $info];
        }
        foreach ($info->parents as $parent) {
            if ($up = $this->method($parent, $name, $depth + 1)) {
                return $up;
            }
        }
        return null;
    }

    /** Is it, or does it extend, a class whose name ends in one of these? */
    public function isA(?string $class, string $pattern, int $depth = 0): bool
    {
        if ($class === null || $depth > 12) {
            return false;
        }
        if (preg_match($pattern, $class)) {
            return true;
        }
        $info = $this->class($class);
        foreach ($info ? [...$info->parents, ...$info->interfaces] : [] as $parent) {
            if ($this->isA($parent, $pattern, $depth + 1)) {
                return true;
            }
        }
        return false;
    }

    /** The repo's classes that extend or implement it, when there are only a few. */
    public function below(string $class, int $depth = 0): array
    {
        $out = [];
        foreach ($depth < 6 ? $this->under[strtolower(ltrim($class, '\\'))] ?? [] : [] as $one) {
            $out[] = $one;
            $out = [...$out, ...$this->below($one, $depth + 1)];
        }
        return array_values(array_unique($out));
    }

    public function prop(?string $class, string $name, string $what = 'props', int $depth = 0): mixed
    {
        $info = $this->class($class);
        if ($info === null || $depth > 12) {
            return null;
        }
        if (isset($info->$what[$name])) {
            return $info->$what[$name];
        }
        foreach ([...$info->parents, ...$info->interfaces] as $parent) {
            if (null !== $up = $this->prop($parent, $name, $what, $depth + 1)) {
                return $up;
            }
        }
        return null;
    }

    /** The one file whose path ends in this, or null: none, or more than one. */
    public function file(string $path, string ...$endings): ?string
    {
        $path = preg_replace('~^(?:\./|/)+|(?<=/)\./~', '', str_replace('\\', '/', $path));
        while (preg_match('~(?:^|/)[^/.]+/\.\./~', $path)) {
            $path = preg_replace('~(^|/)[^/.]+/\.\./~', '$1', $path, 1);
        }
        $path = preg_replace('~^(?:\.\./)+~', '', $path);
        if ($path === '' || str_contains($path, "\x01")) {
            return null;
        }
        foreach ($endings ?: [''] as $end) {
            $want = strtolower($path . $end);
            $found = [];
            foreach ($this->byName[basename($want)] ?? [] as $file) {
                if (strtolower($file) === $want || str_ends_with(strtolower($file), "/$want")) {
                    $found[] = $file;
                }
            }
            if (count($found) > 1) { // the same page of another theme: the shortest path is the app's own
                usort($found, fn($a, $b) => substr_count($a, '/') <=> substr_count($b, '/'));
                if (substr_count($found[0], '/') === substr_count($found[1], '/')) {
                    return null;
                }
            }
            if ($found) {
                return $found[0];
            }
        }
        return null;
    }
}
