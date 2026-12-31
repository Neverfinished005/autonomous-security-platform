<?php
// Task 120 part 2 (D-135): pages. A Blade or Twig page is rewritten as PHP text with the same line
// numbers and followed like any other code; the text is parsed, never run. Its helper calls have a
// name made up for this run, so no code in the repo can use them.
declare(strict_types=1);

namespace Autosp\Flow;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class Pages
{
    public string $p;
    /** @var array<string, list<Node\Stmt>|null> */
    private array $trees = [];
    /** @var array<string, bool> */
    private array $done = [];

    public function __construct(private Engine $engine, private Index $index)
    {
        $this->p = 'a' . bin2hex(random_bytes(8)) . '_';
    }

    /** A file's own code, or a page nobody known shows. */
    public function alone(string $file): void
    {
        $s = new Scope($file, $file);
        $s->top = true;
        if (Index::kind($file) === 'php') {
            $this->engine->page($file, $s, null);
        } else {
            $this->show($file, [], $s, null);
        }
    }

    /** view('name', [...]): the page it names is followed with those values. */
    public function render(array $args, array $at, Scope $s, ?Value $self = null): ?Value
    {
        $args = array_values($args);
        $name = ($args[0] ?? null)?->str;
        $file = $name === null ? null : $this->find($name);
        if ($file === null) {
            return null;
        }
        $data = [];
        foreach (array_slice($args, 1) as $a) {
            foreach ($a->f ?? [] as $k => $v) {
                $data[$k] = $v;
            }
            if ($a->el?->deep() || $a->t) {
                $this->engine->gap('template', $at, "values with names made at run time for $file");
            }
        }
        $this->show($file, $data, $s, $at, $self);
        $v = new Value();
        $v->ext = 'view';
        $v->f = ['name' => Value::known($name), 'data' => new Value()];
        $v->f['data']->f = $data;
        return $v;
    }

    private function find(string $name): ?string
    {
        if ($name === '' || strlen($name) > 200 || preg_match('/[\s<>]/', $name)) {
            return null;
        }
        if (str_ends_with($name, '.twig')) {
            return $this->index->file(preg_replace('~^@!?\w+/~', '', $name));
        }
        $dotted = str_replace('.', '/', preg_replace('/^[\w-]+::/', '', $name));
        return $this->index->file("views/$dotted", '.blade.php', '.php') ?? $this->index->file($name, '.twig', '.html.twig')
            ?? (str_contains($name, '/') || str_ends_with($name, '.php') || str_ends_with($name, '.phtml')
                ? $this->page($name) : null);
    }

    private function page(string $name): ?string
    {
        $file = preg_match('/\.(?:php|phtml|inc)$/', $name) ? $this->index->file($name) : $this->index->file($name, '.php', '.phtml');
        // a page prints; a class file of the same name doesn't
        return $file !== null && preg_match('/\?>|^\s*</', $this->index->text[$file] ?? '') ? $file : null;
    }

    /** A call whose name says it shows a page, on an object. */
    public function byName(string $name, array $args, array $at, Scope $s, Value $on, bool $known): ?Value
    {
        if ($on->ext === 'view') {
            $low = strtolower($name);
            if ($low === 'with' && $args) {
                $data = $on->f['data']->f ?? [];
                $given = array_values($args);
                if ($given[0]->str !== null) {
                    $data[$given[0]->str] = $given[1] ?? new Value();
                }
                foreach ($given[0]->f ?? [] as $k => $v) {
                    $data[$k] = $v;
                }
                $all = new Value();
                $all->f = $data;
                return $this->render([$on->f['name'], $all], $at, $s);
            }
            return $on;
        }
        if (!preg_match('/^(?:render|renderview|renderform|renderpartial|display|fetch|make|partial|view|loadtemplate|draw)$/i', $name)) {
            return null;
        }
        return $this->render($args, $at, $s, $on->cls !== null ? $on : null);
    }

    /** @param array<string, Value> $data */
    private function show(string $file, array $data, Scope $s, ?array $at, ?Value $self = null): void
    {
        $sig = $file . '|' . ($self?->signature() ?? '');
        foreach ($data as $k => $v) {
            $sig .= "|$k=" . $v->signature();
        }
        if ($at !== null && isset($this->done[$sig])) {
            return;
        }
        $this->done[$sig] = true;
        $in = new Scope($file, $file);
        $in->self = $self ?? $s->self;
        $in->cls = $s->cls;
        foreach ($data as $k => $v) {
            $in->vars[(string) $k] = $at === null ? $v : $v->map(function ($t) use ($at, $file) {
                $t = $t->step($at, "into $file");
                $t->hops++;
                return $t;
            });
        }
        if (Index::kind($file) === 'twig') {
            $app = new Value();
            $app->f = ['request' => new Value()];
            $app->f['request']->req = true;
            $in->vars['app'] ??= $app;
        }
        $this->engine->page($file, $in, null);
    }

    /** The code of a file: PHP as it is, a template rewritten as PHP. */
    public function code(string $file): array
    {
        $kind = Index::kind($file);
        if ($kind === 'php') {
            return $this->index->code[$file] ?? [];
        }
        if (!array_key_exists($file, $this->trees)) {
            $this->trees[$file] = [];
            $source = $this->index->text[$file];
            $made = [fn() => $kind === 'blade' ? (new Blade($this->p))->php($source, true) : (new Twig($this->p))->php($source, true),
                fn() => $kind === 'blade' ? (new Blade($this->p))->php($source, false) : (new Twig($this->p))->php($source, false)];
            foreach ($made as $i => $make) {
                try {
                    $php = $make();
                    $this->trees[$file] = $this->index->parse($php);
                    $this->index->compiled[$file] = $php;
                    if ($i === 1) { // the values are read, the page's own if and for are not
                        $this->engine->gap('template', [$file, 1], 'a page read without its conditions and loops');
                    }
                    return $this->trees[$file];
                } catch (\PhpParser\Error | \UnexpectedValueException $e) {
                    $why = $e->getMessage();
                }
            }
            $this->index->errors[] = ['file' => $file, 'error' => $why];
        }
        return $this->trees[$file];
    }

    /** The made-up helper calls inside a rewritten template; null: not one of them. */
    public function helper(string $name, array $args, Scope $s, array $at): ?Value
    {
        if (!str_starts_with($name, $this->p)) {
            return null;
        }
        $a = $args[0] ?? new Value();
        switch (substr($name, strlen($this->p))) {
            case 'e':
                return $a->ext === 'html' ? $a : $this->engine->escape($a, 'q', $at);
            case 'esc': // Twig's e filter with a strategy
                $how = ($args[1] ?? null)?->str ?? 'html';
                if ($how === 'html' || $how === 'html_attr') {
                    return $this->engine->escape($a, $how === 'html' ? 'q' : 'u', $at);
                }
                return $how === 'url' ? $this->engine->escape($a, 'u', $at) : new Value();
            case 'raw':
                return $a;
            case 'get':
                return $this->member($a, (string) ($args[1] ?? new Value())->str, array_slice($args, 2), $at, $s);
            case 'include':
                foreach ($a->f ?? [$a] as $one) {
                    if ($one->str === null || null === $file = $this->find($one->str)) {
                        continue;
                    }
                    $data = ($args[2] ?? null)?->str === 'only' ? [] : $s->vars;
                    foreach (($args[1] ?? new Value())->f ?? [] as $k => $v) {
                        $data[$k] = $v;
                    }
                    if ($file !== $s->file) {
                        $this->show($file, $data, $s, $at);
                    }
                    return new Value();
                }
                foreach (array_slice($args, 1) as $x) {
                    if ($x->deep()) {
                        $this->engine->gap('template', $at, 'a page or component that is not found');
                    }
                }
                return new Value();
            default:
                return new Value();
        }
    }

    /** Twig's a.b: an array's key, a property, or a method b(), getB(), isB(). */
    private function member(Value $on, string $name, array $args, array $at, Scope $s): Value
    {
        if (isset($on->f[$name]) && !$args) {
            return $on->f[$name];
        }
        if ($on->cls !== null) {
            foreach ([$name, "get$name", "is$name", "has$name"] as $m) {
                $found = $this->index->method($on->cls, $m);
                if ($found !== null && $found[0]->stmts !== null) {
                    return $this->engine->invoke(new Func($found[0], $found[1]->file, $found[1]->name, $m), $args, $on, $at);
                }
            }
        }
        $n = new Expr\Variable($name, ['startLine' => $at[1], 'endLine' => $at[1]]);
        if ($on->req) {
            return $this->engine->requestCall($on, $name, $args, $n, $s);
        }
        return $this->engine->prop($on, $name, $n, $s);
    }
}

/** Shared by both: PHP pieces that keep the page's line numbers. */
abstract class Rewriter
{
    protected bool $full = true; // also the page's if and for

    public function __construct(protected string $p)
    {
    }

    protected static function lines(string $was): string
    {
        return str_repeat("\n", substr_count($was, "\n"));
    }

    /** `<?php $code ?>` with the line breaks `$was` had that `$code` doesn't. */
    protected static function put(string $code, string $was): string
    {
        $missing = substr_count($was, "\n") - substr_count($code, "\n");
        return "<?php $code " . str_repeat("\n", max(0, $missing)) . '?>';
    }

    /** From `$at` (an opening bracket), the position after the one that closes it. */
    protected static function closing(string $s, int $at): ?int
    {
        $depth = 0;
        $quote = '';
        for ($i = $at, $n = strlen($s); $i < $n; $i++) {
            $c = $s[$i];
            if ($quote !== '') {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === $quote) {
                    $quote = '';
                }
            } elseif ($c === '"' || $c === "'") {
                $quote = $c;
            } elseif ($c === '(' || $c === '[' || $c === '{') {
                $depth++;
            } elseif (($c === ')' || $c === ']' || $c === '}') && --$depth === 0) {
                return $i + 1;
            }
        }
        return null;
    }

    /** Fixed text of a page: a `<?xml` in it isn't PHP. */
    protected static function plain(string $s): string
    {
        return str_replace('<?', '< ', $s);
    }
}

final class Blade extends Rewriter
{
    private const IFS = 'auth guest can cannot canany error production env hassection sectionmissing feature session context';
    private string $last = '';

    public function php(string $s, bool $full): string
    {
        $this->full = $full;
        $s = preg_replace_callback('/\{\{--.*?--\}\}/s', fn($m) => self::lines($m[0]), $s) ?? $s;
        $s = preg_replace_callback('/@verbatim\b.*?@endverbatim\b/s', fn($m) => self::lines($m[0]), $s) ?? $s;
        $out = '';
        $i = 0;
        $n = strlen($s);
        // PHP blocks, both kinds of echo, component tags, directives
        while (preg_match('/<\?(?:php|=)|@php\b(?!\s*\()|@?\{!!|@?\{\{\{?|<x-[\w.:-]+|(?<![\w@])@\w+/i', $s, $m, PREG_OFFSET_CAPTURE, $i)) {
            [$word, $at] = $m[0];
            $out .= self::plain(substr($s, $i, $at - $i));
            [$code, $i] = $this->piece($s, $word, $at);
            $out .= $code;
        }
        return $out . self::plain(substr($s, $i)) . $this->last;
    }

    /** @return array{0: string, 1: int} */
    private function piece(string $s, string $word, int $at): array
    {
        $to = $at + strlen($word);
        $until = function (string $end) use ($s, $to) {
            $p = stripos($s, $end, $to);
            if ($p === false) {
                throw new \UnexpectedValueException("no $end");
            }
            return $p;
        };
        if (str_starts_with($word, '<?')) {
            $p = stripos($s, '?>', $to);
            return $p === false ? [substr($s, $at) . ' ?>', strlen($s)] : [substr($s, $at, $p + 2 - $at), $p + 2];
        }
        if (strtolower($word) === '@php' && !preg_match('/\G\s*\(/', $s, $m, 0, $to)) {
            $p = $until('@endphp');
            return ['<?php ' . substr($s, $to, $p - $to) . ' ?>', $p + 7];
        }
        if ($word[0] === '@' && str_contains($word, '{')) { // @{{ is left for the browser
            return [substr($word, 1), $to];
        }
        if (str_contains($word, '{')) {
            $end = $word === '{!!' ? '!!}' : ($word === '{{{' ? '}}}' : '}}');
            $p = $until($end);
            $code = trim(substr($s, $to, $p - $to), " \t;");
            $was = substr($s, $at, $p + strlen($end) - $at);
            if (trim($code) === '') {
                return [self::lines($was), $p + strlen($end)];
            }
            return [self::put($word === '{!!' ? "echo $code;" : "echo {$this->p}e($code);", $was), $p + strlen($end)];
        }
        if (str_starts_with($word, '<x-')) {
            return $this->component($s, $word, $at, $to);
        }
        return $this->directive($s, $word, $at, $to);
    }

    private function component(string $s, string $word, int $at, int $to): array
    {
        $data = [];
        while (preg_match('/\G\s*(?:([:@\w.-]+)(?:\s*=\s*("[^"]*"|\'[^\']*\'))?|\{\{.*?\}\}|\{!!.*?!!\}|@\w+(?:\((?:[^()]|\([^()]*\))*\))?)/s', $s, $m, 0, $to) && $m[0] !== '') {
            $to += strlen($m[0]);
            if (!isset($m[2]) || $m[2] === '') {
                continue;
            }
            $name = lcfirst(str_replace(' ', '', ucwords(str_replace(['-', '.'], ' ', ltrim($m[1], ':')))));
            $value = substr($m[2], 1, -1);
            if ($m[1][0] === ':') {
                $data[] = "'$name' => ($value)";
            } elseif (preg_match('/^\s*(?:\{\{(.*)\}\}|\{!!(.*)!!\})\s*$/s', $value, $x)) {
                $data[] = "'$name' => (" . trim($x[1] !== '' ? $x[1] : $x[2]) . ')';
            }
        }
        $view = 'components.' . str_replace('::', '.', substr($word, 3));
        $call = $this->p . "include(['$view', '$view.index'], [" . implode(', ', $data) . "], 'only');";
        $was = substr($s, $at, $to - $at);
        // what is left is `>` or `/>`: text
        return [self::put(str_replace(["\r", "\n"], ' ', $call), $was) . '<i', $to];
    }

    private function directive(string $s, string $word, int $at, int $to): array
    {
        $name = strtolower(substr($word, 1));
        $arg = null;
        if (preg_match('/\G[ \t]*\(/', $s, $m, 0, $to)) {
            $open = $to + strlen($m[0]) - 1;
            $end = self::closing($s, $open);
            if ($end !== null) {
                $arg = substr($s, $open + 1, $end - $open - 2);
                $to = $end;
            }
        }
        $was = substr($s, $at, $to - $at);
        $code = $this->code($name, $arg);
        if ($code === null) { // an e-mail address, a CSS rule, or a directive that shows nothing
            return [self::lines($was) . ($arg === null ? ' ' : ''), $to];
        }
        return [$code === '' ? self::lines($was) : self::put($code, $was), $to];
    }

    private function code(string $name, ?string $arg): ?string
    {
        if ($name === 'php') {
            return "$arg;";
        }
        if (in_array($name, ['include', 'includeif', 'component', 'livewire', 'extends', 'includefirst'], true) && $arg !== null) {
            $call = "{$this->p}include($arg);";
            if ($name === 'extends') {
                $this->last = "<?php $call ?>";
                return '';
            }
            return $call;
        }
        if (in_array($name, ['includewhen', 'includeunless'], true) && $arg !== null) {
            return "{$this->p}includewhen($arg);";
        }
        if ($name === 'each') {
            return '';
        }
        if ($name === 'section' && $arg !== null && preg_match('/^\s*(?:\'[^\']*\'|"[^"]*")\s*,(.*)$/s', $arg, $m)) {
            return "echo {$this->p}e({$m[1]});";
        }
        if (!$this->full) {
            return $name === 'foreach' && $arg !== null && preg_match('/^(.*)\bas\b\s*(?:\$\w+\s*=>\s*)?(\$\w+)\s*$/s', $arg, $m)
                ? "foreach ($m[1] as $m[2]) { break; }" : '';
        }
        switch ($name) {
            case 'if': case 'elseif': case 'foreach': case 'for': case 'while':
                return "$name ($arg):";
            case 'unless':
                return "if (!($arg)):";
            case 'isset':
                return "if (isset($arg)):";
            case 'empty':
                return $arg === null ? 'endforeach; if (true):' : "if (empty($arg)):";
            case 'forelse':
                return "foreach ($arg):";
            case 'endforelse':
                return 'endif;';
            case 'else': return 'else:';
            case 'endif': case 'endforeach': case 'endfor': case 'endwhile':
                return "$name;";
            case 'endunless': case 'endisset': case 'endempty': case 'endswitch':
                return 'endif;';
            case 'switch':
                return "\${$this->p}on = ($arg); if (false):";
            case 'case':
                return "elseif (\${$this->p}on == ($arg)):";
            case 'default':
                return 'elseif (true):';
            case 'elsecan': case 'elsecannot': case 'elsecanany': case 'elseauth': case 'elseguest':
                return 'elseif (true):';
        }
        $ifs = explode(' ', self::IFS);
        if (in_array($name, $ifs, true) && ($arg !== null || in_array($name, ['auth', 'guest', 'production'], true))) {
            return 'if (true):';
        }
        if (str_starts_with($name, 'end') && in_array(substr($name, 3), $ifs, true) && $name !== 'endhassection' && $name !== 'endsectionmissing') {
            return 'endif;';
        }
        return null;
    }
}

/** Twig's own expressions, rewritten as PHP ones that mean the same to the follower. */
final class Twig extends Rewriter
{
    /** @var list<array{0: string, 1: string}> */
    private array $tokens = [];
    private int $i = 0;
    /** @var list<bool> */
    private array $auto = [true];
    private string $last = '';

    public function php(string $s, bool $full): string
    {
        $this->full = $full;
        $s = preg_replace_callback('/\{#.*?#\}/s', fn($m) => self::lines($m[0]), $s) ?? $s;
        $s = preg_replace_callback('/\{%-?\s*(verbatim|raw)\s*-?%\}.*?\{%-?\s*end\1\s*-?%\}/s', fn($m) => self::lines($m[0]), $s) ?? $s;
        $out = '';
        $i = 0;
        $open = [];
        while (preg_match('/\{\{[-~]?|\{%[-~]?/', $s, $m, PREG_OFFSET_CAPTURE, $i)) {
            [$word, $at] = $m[0];
            $out .= self::plain(substr($s, $i, $at - $i));
            $from = $at + strlen($word);
            $end = $this->ends($s, $from, $word[1] === '{' ? '}}' : '%}');
            $inner = rtrim(trim(substr($s, $from, $end - $from)), '-~');
            $was = substr($s, $at, $end + 2 - $at);
            $i = $end + 2;
            $code = $word[1] === '{' ? $this->echoed($inner) : $this->tag(trim($inner), $open);
            $out .= $code === '' ? self::lines($was) : self::put($code, $was);
        }
        return $out . self::plain(substr($s, $i)) . $this->last;
    }

    private function ends(string $s, int $at, string $close): int
    {
        $quote = '';
        $depth = 0;
        for ($n = strlen($s); $at < $n - 1; $at++) {
            $c = $s[$at];
            if ($quote !== '') {
                if ($c === '\\') {
                    $at++;
                } elseif ($c === $quote) {
                    $quote = '';
                }
            } elseif ($c === '"' || $c === "'") {
                $quote = $c;
            } elseif ($depth <= 0 && substr($s, $at, 2) === $close) {
                return $at;
            } elseif ($c === '{') {
                $depth++;
            } elseif ($c === '}') {
                $depth--;
            }
        }
        throw new \UnexpectedValueException("no $close");
    }

    private function echoed(string $e): string
    {
        $this->read($e);
        [$php, $safe] = $this->ternary();
        $this->finish();
        return $safe || !end($this->auto) ? "echo $php;" : "echo {$this->p}e($php);";
    }

    private function expr(string $e): string
    {
        $this->read($e);
        [$php] = $this->ternary();
        $this->finish();
        return $php;
    }

    private function tag(string $t, array &$open): string
    {
        preg_match('/^(\w+)\s*(.*)$/s', $t, $m);
        [$name, $rest] = [$m[1] ?? '', trim($m[2] ?? '')];
        switch ($name) {
            case 'autoescape':
                $this->auto[] = $rest !== 'false';
                return '';
            case 'endautoescape':
                count($this->auto) > 1 && array_pop($this->auto);
                return '';
            case 'set':
                if (preg_match('/^(\w+(?:\s*,\s*\w+)*)\s*=\s*(.*)$/s', $rest, $x)) {
                    $names = preg_split('/\s*,\s*/', $x[1]);
                    return count($names) === 1 ? "\$$names[0] = " . $this->expr($x[2]) . ';' : '';
                }
                return '';
            case 'include':
            case 'embed':
            case 'extends':
                preg_match('/^(.*?)(?:\s+ignore\s+missing)?(?:\s+with\s+(.*?))?(\s+only)?$/s', $rest, $x);
                $call = "{$this->p}include(" . $this->expr($x[1]) . ', ' . (($x[2] ?? '') === '' ? '[]' : $this->expr($x[2]))
                    . (isset($x[3]) ? ", 'only'" : '') . ');';
                if ($name === 'extends') {
                    $this->last = "<?php $call ?>";
                    return '';
                }
                return $call;
            case 'block':
                if (preg_match('/^\w+\s+(.+)$/s', $rest, $x)) {
                    return $this->echoed($x[1]);
                }
                return '';
            case 'for':
                if (!preg_match('/^(\w+)(?:\s*,\s*(\w+))?\s+in\s+(.*?)(?:\s+if\s+.*)?$/s', $rest, $x)) {
                    return '';
                }
                $head = 'foreach (' . $this->expr($x[3]) . ' as $' . ($x[2] !== '' ? "$x[1] => \$$x[2]" : $x[1]) . ')';
                $open[] = 'for';
                return $this->full ? "$head:" : "$head { break; }";
            case 'if':
                $open[] = 'if';
                return $this->full ? 'if (' . $this->expr($rest) . '):' : '';
            case 'elseif':
                return $this->full ? 'elseif (' . $this->expr($rest) . '):' : '';
            case 'else':
                if (!$this->full) {
                    return '';
                }
                if (end($open) === 'for') {
                    $open[count($open) - 1] = 'if';
                    return 'endforeach; if (true):';
                }
                return 'else:';
            case 'endif':
            case 'endfor':
                $was = array_pop($open);
                return $this->full ? ($was === 'for' ? 'endforeach;' : 'endif;') : '';
            default:
                return ''; // trans, form_theme, import, macro, block ends: no value shown
        }
    }

    private function read(string $e): void
    {
        $this->tokens = [];
        $this->i = 0;
        $at = 0;
        while ($at < strlen($e)) {
            if (!preg_match('/\G(?:(\s+)|("(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\')|(\d+(?:\.\d+)?)|([A-Za-z_]\w*)|(\?\?|\?:|\?\.|=>|==|!=|<=>|<=|>=|\/\/|\*\*|\.\.\.?|[-+*\/%~<>|.,:?()\[\]{}=]))/s', $e, $m, 0, $at)) {
                throw new \UnexpectedValueException('a Twig expression it can not read');
            }
            $at += strlen($m[0]);
            if (($m[1] ?? '') === '') {
                $this->tokens[] = isset($m[5]) ? ['op', $m[5]] : (isset($m[4]) ? ['name', $m[4]] : (isset($m[3]) ? ['num', $m[3]] : ['str', $m[2]]));
            }
        }
    }

    private function finish(): void
    {
        if ($this->i < count($this->tokens)) {
            throw new \UnexpectedValueException('a Twig expression it can not read');
        }
    }

    private function is(string ...$ops): bool
    {
        $t = $this->tokens[$this->i] ?? null;
        return $t !== null && $t[0] !== 'str' && in_array($t[1], $ops, true);
    }

    private function take(string $op): bool
    {
        if ($this->is($op)) {
            $this->i++;
            return true;
        }
        return false;
    }

    private function need(string $op): void
    {
        if (!$this->take($op)) {
            throw new \UnexpectedValueException("a Twig expression without its $op");
        }
    }

    /** [PHP text, marked safe] */
    private function ternary(): array
    {
        $a = $this->binary();
        if ($this->take('?:') || $this->take('??')) {
            $b = $this->ternary();
            return ["({$a[0]} ?? {$b[0]})", $a[1] && $b[1]];
        }
        if ($this->take('?')) {
            $b = $this->ternary();
            $c = $this->take(':') ? $this->ternary() : ["''", true];
            $fixed = fn($x) => (bool) preg_match('/^\'[^\']*\'$|^"[^"$]*"$/', $x[0]);
            return ["({$a[0]} ? {$b[0]} : {$c[0]})", ($b[1] || $fixed($b)) && ($c[1] || $fixed($c)) && ($b[1] || $c[1])];
        }
        return $a;
    }

    private function binary(): array
    {
        $a = $this->unary();
        while (true) {
            if ($this->is('~')) {
                $this->i++;
                $b = $this->unary();
                $a = ["({$a[0]} . {$b[0]})", false];
            } elseif ($this->is('or', 'and', '==', '!=', '<', '>', '<=', '>=', '<=>', '+', '-', '*', '/', '//', '%', '**', '..', 'in', 'matches', 'xor')) {
                $this->i++;
                $b = $this->unary();
                $a = ["((bool) [{$a[0]}, {$b[0]}])", false];
            } elseif ($this->is('starts', 'ends')) {
                $this->i++;
                $this->need('with');
                $b = $this->unary();
                $a = ["((bool) [{$a[0]}, {$b[0]}])", false];
            } elseif ($this->is('not')) {
                $this->i++;
                $this->need('in');
                $b = $this->unary();
                $a = ["((bool) [{$a[0]}, {$b[0]}])", false];
            } elseif ($this->is('is')) {
                $this->i++;
                $this->take('not');
                $this->i++; // the test's name, of one or two words
                if ($this->is('as', 'by')) {
                    $this->i++;
                }
                if ($this->is('(')) {
                    $this->list('(', ')');
                } elseif (($this->tokens[$this->i][0] ?? '') === 'num') {
                    $this->i++;
                }
                $a = ["((bool) {$a[0]})", false];
            } else {
                return $a;
            }
        }
    }

    private function unary(): array
    {
        if ($this->is('not', '-', '+')) {
            $this->i++;
            return ["((bool) {$this->unary()[0]})", false];
        }
        return $this->postfix($this->primary());
    }

    private function primary(): array
    {
        $t = $this->tokens[$this->i++] ?? throw new \UnexpectedValueException('an empty Twig expression');
        if ($t[0] === 'str') {
            if ($t[1][0] === '"' && str_contains($t[1], '#{')) {
                return [$this->interpolated(substr($t[1], 1, -1)), false];
            }
            return ["'" . addcslashes(stripcslashes(substr($t[1], 1, -1)), "'\\") . "'", false];
        }
        if ($t[0] === 'num') {
            return [$t[1], false];
        }
        if ($t[1] === '(') {
            $a = $this->ternary();
            if ($this->is(',')) { // (a, b) => ...
                $names = [$a[0]];
                while ($this->take(',')) {
                    $names[] = $this->ternary()[0];
                }
                $this->need(')');
                $this->need('=>');
                return ['(fn(' . implode(', ', $names) . ") => {$this->ternary()[0]})", false];
            } else {
                $this->need(')');
            }
            return ["({$a[0]})", $a[1]];
        }
        if ($t[1] === '[') {
            $this->i--;
            return ['[' . implode(', ', $this->list('[', ']')) . ']', false];
        }
        if ($t[1] === '{') {
            return [$this->hash(), false];
        }
        if ($t[0] !== 'name') {
            throw new \UnexpectedValueException('a Twig expression it can not read');
        }
        if (in_array(strtolower($t[1]), ['true', 'false', 'null', 'none'], true)) {
            return [strtolower($t[1]) === 'none' ? 'null' : $t[1], false];
        }
        if ($this->is('(')) {
            $args = $this->list('(', ')');
            return $t[1] === 'include' ? ["{$this->p}include(" . implode(', ', $args) . ')', true]
                : ["{$this->p}function([" . implode(', ', $args) . '])', false];
        }
        if ($this->take('=>')) {
            return ["(fn(\$$t[1]) => {$this->ternary()[0]})", false];
        }
        return ["\$$t[1]", false];
    }

    private function interpolated(string $s): string
    {
        $parts = [];
        foreach (preg_split('/#\{(.*?)\}/s', $s, -1, PREG_SPLIT_DELIM_CAPTURE) as $i => $part) {
            if ($i % 2 === 0) {
                $parts[] = "'" . addcslashes($part, "'\\") . "'";
            } else {
                $inner = new self($this->p);
                $parts[] = $inner->expr($part);
            }
        }
        return '(' . implode(' . ', $parts) . ')';
    }

    private function hash(): string
    {
        $out = [];
        while (!$this->take('}')) {
            $t = $this->tokens[$this->i] ?? throw new \UnexpectedValueException('a Twig list without its end');
            if ($t[1] === '(') {
                $this->i++;
                $key = $this->ternary()[0];
                $this->need(')');
            } elseif ($t[1] === '...') {
                $this->i++;
                $out[] = '...' . $this->ternary()[0];
                $this->take(',');
                continue;
            } else {
                $this->i++;
                $key = $t[0] === 'str' ? "'" . addcslashes(stripcslashes(substr($t[1], 1, -1)), "'\\") . "'" : "'$t[1]'";
                if ($t[0] === 'name' && !$this->is(':')) { // {name} for {name: name}
                    $out[] = "$key => \$$t[1]";
                    $this->take(',');
                    continue;
                }
            }
            $this->need(':');
            $out[] = "$key => {$this->ternary()[0]}";
            $this->take(',');
        }
        return '[' . implode(', ', $out) . ']';
    }

    /** @return list<string> */
    private function list(string $from, string $to): array
    {
        $this->need($from);
        $out = [];
        while (!$this->take($to)) {
            if ($this->i >= count($this->tokens)) {
                throw new \UnexpectedValueException('a Twig list without its end');
            }
            if (($this->tokens[$this->i][0] ?? '') === 'name' && in_array($this->tokens[$this->i + 1][1] ?? '', ['=', ':'], true)) {
                $this->i += 2; // a named argument
            }
            $spread = $this->take('...') ? '...' : '';
            $out[] = $spread . $this->ternary()[0];
            $this->take(',');
        }
        return $out;
    }

    private function postfix(array $a): array
    {
        while (true) {
            if ($this->take('.') || $this->take('?.')) {
                $t = $this->tokens[$this->i++] ?? throw new \UnexpectedValueException('a Twig expression that ends in a dot');
                $args = $this->is('(') ? $this->list('(', ')') : [];
                $a = ["{$this->p}get(" . implode(', ', [$a[0], "'" . trim($t[1], "'\"") . "'", ...$args]) . ')', false];
            } elseif ($this->is('[')) {
                $this->i++;
                if ($this->is(':')) {
                    $this->i++;
                    $this->is(']') || $this->ternary();
                } else {
                    $key = $this->ternary()[0];
                    if ($this->take(':')) {
                        $this->is(']') || $this->ternary();
                    } else {
                        $a = ["{$a[0]}[$key]", false];
                    }
                }
                $this->need(']');
            } elseif ($this->take('|')) {
                $name = ($this->tokens[$this->i++] ?? ['', ''])[1];
                $args = $this->is('(') ? $this->list('(', ')') : [];
                $a = $this->filter($a, $name, $args);
            } else {
                return $a;
            }
        }
    }

    private function filter(array $a, string $name, array $args): array
    {
        $rest = $args ? ', ' . implode(', ', $args) : '';
        return match (true) {
            $name === 'raw' => [$a[0], true],
            $name === 'e' || $name === 'escape' => ["{$this->p}esc($a[0]$rest)", true],
            $name === 'nl2br' => $a[1] ? $a : ["{$this->p}e($a[0])", true],
            in_array($name, ['length', 'number_format', 'round', 'abs', 'date', 'date_modify', 'format_number', 'format_date', 'format_datetime', 'format_currency', 'ago', 'time_diff'], true) => ["((bool) $a[0])", false],
            in_array($name, ['trans', 't', 'slug', 'json_encode', 'url_encode', 'data_uri', 'country_name', 'language_name'], true) => $name === 'json_encode' ? ["\\json_encode($a[0])", false] : ($name === 'url_encode' ? ["\\rawurlencode($a[0])", false] : ["{$this->p}function([$a[0]])", false]),
            in_array($name, ['join'], true) => ['\\implode(' . ($args[0] ?? "''") . ", $a[0])", false],
            $name === 'default' => ["($a[0] ?? " . ($args[0] ?? "''") . ')', $a[1]],
            $name === 'merge' => ["\\array_merge($a[0]$rest)", false],
            $name === 'replace' || $name === 'format' => ["\\str_replace($a[0]$rest)", false],
            $name === 'map' && $args => ["\\array_map($args[0], $a[0])", false],
            in_array($name, ['first', 'last'], true) => ["\\current($a[0])", false],
            in_array($name, ['markdown', 'markdown_to_html', 'purify', 'sanitize_html', 'inline_css'], true) => ["{$this->p}function([$a[0]])", true],
            $name === 'striptags' => ["\\strip_tags($a[0])", false],
            default => ["\\trim($a[0])", false], // upper, trim, slice, and the repo's own: the value stays in it
        };
    }
}
