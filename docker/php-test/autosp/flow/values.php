<?php
// Task 120 part 2 (D-135): what the follower knows about a value. A value is where it came from,
// never what it is: nothing of the repo is run.
declare(strict_types=1);

namespace Autosp\Flow;

/** One request value on its way: where it started, what happened to it, and each step. */
final class Taint
{
    /** @var array{0: string, 1: int, 2: int}|null [file, line, function] where SQL text was built from it */
    public ?array $sql = null;
    public bool $sqlish = false;
    public ?array $html = null; // where it was joined to HTML
    public string $esc = '';    // HTML-escaped: q both quotes, d double quotes only, n no quotes, u for URLs too
    public string $wrong = '';  // escaped, but not for the place it was put in
    public bool $quoted = false; // passed through a SQL quoting function
    public bool $checked = false; // the code tested it before using it
    public bool $name = false;    // the name of a request field, not its value
    public int $hops = 0;
    /** @var list<array{file: string, line: int, what: string}> */
    public array $steps = [];

    public function __construct(public string $file, public int $line, public string $text)
    {
        $this->steps[] = ['file' => $file, 'line' => $line, 'what' => $text];
    }

    public function key(): string
    {
        return "$this->file:$this->line:$this->text|" . ($this->sql ? "{$this->sql[0]}:{$this->sql[1]}:" . (int) $this->sqlish : '')
            . '|' . ($this->html ? "{$this->html[0]}:{$this->html[1]}" : '') . "|$this->esc|$this->wrong|"
            . (int) $this->quoted . (int) $this->checked . (int) $this->name;
    }

    public function step(array $at, string $what): self
    {
        $t = clone $this;
        if (count($t->steps) < 40) {
            $t->steps[] = ['file' => $at[0], 'line' => $at[1], 'what' => $what];
        }
        return $t;
    }
}

/** An abstract value. Objects are shared, as in PHP; arrays are copied when written. */
final class Value
{
    /** @var array<string, Taint> */
    public array $t = [];
    /** @var array<string, Value>|null known keys or properties */
    public ?array $f = null;
    /** @var array<string, Value> objects its declared types name, made when first read */
    public array $lazy = [];
    public ?Value $el = null;     // what unknown keys hold
    public ?string $cls = null;   // class name, when known
    public ?string $str = null;   // the exact text, when the code fixes it
    public ?string $text = null;  // text with \x01 for each unknown part
    public bool $num = false;     // shown to be a number or true/false
    public string $esc = '';      // the whole value went through an escaping function
    /** @var list<Func> */
    public array $fns = [];
    public bool $req = false;     // a request object the repo doesn't define
    public string $bag = '';      // $request->query, ->headers, ...
    public bool $pending = false; // its constructor hasn't been followed yet
    public string $ext = '';      // what kind of library object
    public ?bool $bool = null;    // true or false, written in the code
    /** @var array<string, bool> fields the validation rules limit */
    public array $limited = [];

    public static function known(string $s): self
    {
        $v = new self();
        $v->str = $v->text = $s;
        return $v;
    }

    public static function number(): self
    {
        $v = new self();
        $v->num = true;
        return $v;
    }

    public static function flag(?bool $is): self
    {
        $v = self::number();
        $v->bool = $is;
        return $v;
    }

    public static function of(string $cls): self
    {
        $v = new self();
        $v->cls = $cls;
        return $v;
    }

    /** @param array<string, Taint> $t */
    public static function tainted(array $t): self
    {
        $v = new self();
        $v->t = $t;
        return $v;
    }

    public function skeleton(): string
    {
        return $this->str ?? $this->text ?? ($this->num ? '0' : "\x01");
    }

    public function isObject(): bool
    {
        return $this->cls !== null || $this->req || $this->ext !== '';
    }

    /** Every taint in it, to a small depth: what a call into unread code would carry away. */
    public function deep(int $depth = 0): array
    {
        $out = $this->t;
        if ($depth < 3) {
            if ($this->el) {
                $out += $this->el->deep($depth + 1);
            }
            foreach ($this->f ?? [] as $v) {
                $out += $v->deep($depth + 1);
            }
            foreach ($this->lazy as $v) {
                $out += $v->deep($depth + 1);
            }
        }
        return $out;
    }

    public function element(): self
    {
        $out = $this->el;
        foreach ($this->f ?? [] as $v) {
            $out = self::join($out, $v);
        }
        return self::join($out, $this->t ? self::tainted($this->t) : null) ?? new self();
    }

    public static function join(?self $a, ?self $b, int $depth = 0): ?self
    {
        if ($a === null || $a === $b) {
            return $b;
        }
        if ($b === null) {
            return $a;
        }
        $v = new self();
        $v->t = $a->t + $b->t;
        if (count($v->t) > 8) {
            $v->t = array_slice($v->t, 0, 8, true);
        }
        $v->num = $a->num && $b->num;
        $v->bool = $a->bool === $b->bool ? $a->bool : null;
        $v->esc = $a->esc === $b->esc ? $a->esc : '';
        $v->str = $a->str === $b->str ? $a->str : null;
        $v->text = $a->text === $b->text ? $a->text : null;
        $v->cls = $a->cls ?? $b->cls;
        $v->req = $a->req || $b->req;
        $v->bag = $a->bag ?: $b->bag;
        $v->ext = $a->ext ?: $b->ext;
        $v->limited = $a->limited + $b->limited;
        $v->fns = $a->fns === $b->fns ? $a->fns : array_slice([...$a->fns, ...$b->fns], 0, 4);
        if ($a->f !== null || $b->f !== null) {
            $v->f = $a->f ?? [];
            foreach ($b->f ?? [] as $k => $x) {
                $v->f[$k] = isset($v->f[$k]) && $depth < 3 ? self::join($v->f[$k], $x, $depth + 1) : $v->f[$k] ?? $x;
            }
        }
        $v->lazy = $a->lazy + $b->lazy;
        $v->el = $depth < 3 ? self::join($a->el, $b->el, $depth + 1) : $a->el ?? $b->el;
        return $v;
    }

    public function signature(int $depth = 0): string
    {
        $s = implode('&', array_keys($this->t)) . ($this->num ? 'N' . match ($this->bool) { true => '1', false => '0', null => '' } : '') . ($this->req ? "R$this->bag" : '')
            . "$this->ext$this->esc" . ($this->cls ?? '')
            . ($this->text !== null || $this->str !== null ? ':' . substr(md5($this->skeleton()), 0, 8) : '');
        foreach ($this->fns as $f) {
            $s .= "F$f->id";
        }
        if ($depth < 3) {
            if ($this->el) {
                $s .= '[' . $this->el->signature($depth + 1) . ']';
            }
            foreach ($this->f ?? [] as $k => $v) {
                $s .= "{{$k}:" . $v->signature($depth + 1) . '}';
            }
            foreach ($this->lazy as $k => $v) {
                if ($v->deep($depth + 1)) {
                    $s .= "{{$k}:" . $v->signature($depth + 1) . '}';
                }
            }
        }
        return strlen($s) > 200 ? md5($s) : $s;
    }

    /** The same change to every taint in it, nested ones too. */
    public function map(callable $change, int $depth = 0): self
    {
        if ($depth > 3 || !$this->deep()) {
            return $this;
        }
        $v = clone $this;
        $v->t = [];
        foreach ($this->t as $t) {
            $t = $change($t);
            if ($t !== null) {
                $v->t[$t->key()] = $t;
            }
        }
        if ($v->el) {
            $v->el = $v->el->map($change, $depth + 1);
        }
        if ($v->f !== null) {
            $v->f = array_map(fn($x) => $x->map($change, $depth + 1), $v->f);
        }
        return $v;
    }
}

/** A function, method or closure with what it captured. */
final class Func
{
    private static int $next = 0;
    public int $id;

    /** @param array<string, Value> $vars */
    public function __construct(
        public \PhpParser\Node\FunctionLike $node,
        public string $file,
        public ?string $cls,
        public string $name,
        public array $vars = [],
        public ?Value $self = null,
        public int $base = 0,
    ) {
        $this->id = ++self::$next;
    }
}

/** One running function or page. */
final class Scope
{
    /** @var array<string, Value> */
    public array $vars = [];
    /** @var array<string, bool> expressions the code has tested */
    public array $guards = [];
    public ?Value $ret = null;
    public ?Value $self = null;
    public ?string $cls = null;
    public string $page = '';  // the HTML printed so far, with \x01 for values
    public bool $top = false;  // a file's own code, outside any function
    public ?Func $fn = null;

    public function __construct(public string $file, public string $name, public int $base = 0)
    {
    }
}

/** Where in an HTML page the next piece of text lands. */
final class Place
{
    /** [place, attribute]: text, dq, sq, bare (an attribute without quotes), tag, script, jsstring, style, comment */
    public static function at(string $html): array
    {
        // from the last tag on is enough, unless a script or a comment is still open
        $low = strtolower($html);
        foreach (['script', 'style'] as $raw) {
            $open = strrpos($low, "<$raw");
            if ($open !== false && strpos($low, "</$raw", $open) === false) {
                $end = self::tagEnd($html, $open);
                if ($end !== null) {
                    if ($raw === 'script' && preg_match('~\stype\s*=\s*["\']?(?!text/javascript|module|application/javascript)[\w/+.-]+~i', substr($html, $open, $end - $open))) {
                        return ['comment', '']; // a template or data: the browser doesn't run it
                    }
                    return [$raw === 'script' ? self::script(substr($html, $end)) : 'style', ''];
                }
            }
        }
        $comment = strrpos($html, '<!--');
        if ($comment !== false && strpos($html, '-->', $comment) === false) {
            return ['comment', ''];
        }
        $open = -1;
        $at = 0;
        while (preg_match('~<[a-z][\w:-]*~i', $html, $m, PREG_OFFSET_CAPTURE, $at)) {
            $end = self::tagEnd($html, $m[0][1]);
            if ($end === null) {
                $open = $m[0][1] + strlen($m[0][0]);
                break;
            }
            $at = $end;
        }
        return $open < 0 ? ['text', ''] : self::inTag(substr($html, $open));
    }

    public static function isAttribute(string $html): bool
    {
        return !str_contains($html, '<') && preg_match('/(?:^|[\s"\'])[\w:-]+=(["\'])(?:(?!\1)[^<>])*$/', $html);
    }

    /** The position after the tag's `>`, or null while it is open. */
    private static function tagEnd(string $html, int $from): ?int
    {
        $quote = '';
        for ($i = $from, $n = strlen($html); $i < $n; $i++) {
            $c = $html[$i];
            if ($quote !== '') {
                $quote = $c === $quote ? '' : $quote;
            } elseif (($c === '"' || $c === "'") && preg_match('/=\s*$/', substr($html, max(0, $i - 8), min(8, $i)))) {
                $quote = $c;
            } elseif ($c === '>') {
                return $i + 1;
            }
        }
        return null;
    }

    private static function inTag(string $s): array
    {
        $name = '';
        while (preg_match('~^[\s/\x01]*([^\s=<>/"\'\x01]+)(\s*=\s*)?~', $s, $m)) {
            $name = strtolower($m[1]);
            $s = substr($s, strlen($m[0]));
            if (!isset($m[2])) {
                continue;
            }
            if ($s === '') {
                return ['bare', $name];
            }
            if ($s[0] === '"' || $s[0] === "'") {
                $close = strpos($s, $s[0], 1);
                if ($close === false) {
                    return [$s[0] === '"' ? 'dq' : 'sq', $name . (strlen($s) === 1 ? '=' : '')];
                }
                $s = substr($s, $close + 1);
            } else {
                preg_match('~^[^\s>]*~', $s, $v);
                if ($v[0] === $s) {
                    return ['bare', $name];
                }
                $s = substr($s, strlen($v[0]));
            }
        }
        return ['tag', ''];
    }

    private static function script(string $js): string
    {
        $quote = '';
        for ($i = 0, $n = strlen($js); $i < $n; $i++) {
            $c = $js[$i];
            if ($c === '\\' && $quote !== '') {
                $i++;
            } elseif ($quote !== '') {
                $quote = $c === $quote || ($c === "\n" && $quote !== '`') ? '' : $quote;
            } elseif ($c === '"' || $c === "'" || $c === '`') {
                $quote = $c;
            }
        }
        return $quote === '' ? 'script' : 'jsstring';
    }

    /** Why a value escaped as `$esc` isn't safe here; '' when it is. '?' when a person should look. */
    public static function wrong(string $esc, string $html): string
    {
        if (self::isAttribute($html)) { // ` value="`: a piece of a tag built on its own
            $html = "<x $html";
        }
        [$place, $name] = self::at($html);
        if ($place === 'bare') {
            return $esc === 'u' ? '' : 'an attribute without quotes';
        }
        if ($esc === 'u') {
            return '';
        }
        if ($place === 'script' || $place === 'style' || $place === 'tag') {
            return ['script' => 'a script', 'style' => 'a style block', 'tag' => "a tag's own text"][$place];
        }
        if ($place === 'jsstring') {
            return '?a text inside a script';
        }
        $attribute = rtrim($name, '=');
        if ($place === 'dq' || $place === 'sq') {
            if ($esc === 'n' || ($esc === 'd' && $place === 'sq')) {
                return 'an attribute whose quote it leaves as it is';
            }
            if (str_starts_with($attribute, 'on')) {
                return 'an event handler';
            }
            if (str_ends_with($name, '=') && in_array($attribute, ['href', 'src', 'action', 'formaction', 'data', 'xlink:href'], true)) {
                return '?a whole link address';
            }
        }
        return '';
    }
}
