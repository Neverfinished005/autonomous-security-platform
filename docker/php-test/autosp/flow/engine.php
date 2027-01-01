<?php
// Task 120 part 2 (D-135): request values followed through assignments, calls, returns, objects and
// pages. It interprets PHP on abstract values (values.php); the repo's code is never run.
//
// SQL (CWE-89): text built from a request value reaches a query call. HTML (CWE-79): it is printed
// without the escaping its place needs. A link it can't follow is counted in `gaps` with a reason.
declare(strict_types=1);

namespace Autosp\Flow;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;

final class Limit extends \Exception
{
}

final class Engine
{
    private const ROOT_STEPS = 300000;
    private const DEPTH = 22;
    private const GAPS = 20000;
    // how often one function is followed from one starting point: with a request value, without one
    private const VISITS = 60;
    private const CLEAN_VISITS = 12;

    /** @var array<string, array> */
    public array $findings = [];
    /** @var array<string, array> escaped, but not for its place; no request value shown */
    public array $places = [];
    /** @var array<string, bool|null> page values: true while every look says it is a number */
    public array $numbers = [];
    /** @var array<string, array> */
    public array $gaps = [];
    public bool $moreGaps = false;
    public int $functions = 0;
    public string $stopped = '';

    private int $steps = 0;
    private int $turn = 0;
    private int $writes = 0;
    private int $made = 0;     // taints started so far
    private bool $plain = false; // this answer isn't HTML (a JSON or text header was sent)
    /** @var array<string, Value> */
    private array $memo = [];
    /** @var array<string, int> */
    private array $visits = [];
    /** @var list<int> node ids now running */
    private array $stack = [];
    /** @var array<string, Value> */
    private array $statics = [];
    /** @var array<string, Value> */
    private array $globals = [];
    /** @var list<Func> closures no known code called */
    private array $closures = [];
    /** @var array<int, bool> */
    private array $called = [];
    /** @var array<int, bool> reached from this starting point */
    private array $now = [];
    private Pages $pages;

    public function __construct(public Index $index, private float $deadline, public bool $strict, private int $part = 0, private int $parts = 1)
    {
        $this->pages = new Pages($this, $index);
    }

    public function run(): void
    {
        try {
            foreach ($this->index->text as $file => $_) {
                $this->root(fn() => $this->pages->alone($file));
            }
            $first = $later = [];
            foreach ($this->index->functions as [$node, $file]) {
                $fn = new Func($node, $file, null, $node->name->toString());
                isset($this->index->named[strtolower($fn->name)]) ? $later[] = $fn : $first[] = $fn;
            }
            foreach ($this->index->classes as $info) {
                foreach ($info->methods as $name => $node) {
                    if ($node->stmts !== null) {
                        $fn = new Func($node, $info->file, $info->name, $node->name->toString());
                        isset($this->index->named[$name]) && !$this->isAction($fn) ? $later[] = $fn : $first[] = $fn;
                    }
                }
            }
            $this->functions = count($first) + count($later);
            foreach ($first as $fn) {
                $this->root(fn() => $this->start($fn));
            }
            foreach ($later as $fn) { // one a starting point has reached was followed with real values
                $this->root(fn() => isset($this->called[spl_object_id($fn->node)]) ? null : $this->start($fn));
            }
            for ($i = 0; $i < count($this->closures); $i++) {
                $fn = $this->closures[$i];
                if (!isset($this->called[spl_object_id($fn->node)])) {
                    $this->root(fn() => $this->start($fn));
                }
            }
        } catch (Limit $e) {
            $this->stopped = $e->getMessage();
        }
    }

    private function root(callable $go): void
    {
        if ($this->turn++ % $this->parts !== $this->part) {
            return; // another process of the same analysis starts here
        }
        $this->steps = 0;
        $this->plain = false;
        $this->stack = [];
        // each starting point is its own request: nothing another one stored is there
        $this->globals = $this->statics = $this->memo = $this->visits = [];
        $this->now = [];
        try {
            $go();
            $this->called += $this->now; // not when it was cut short
        } catch (Limit $e) {
            if ($e->getMessage() !== 'steps') {
                throw $e;
            }
        }
    }

    public function tick(array $at): void
    {
        if (++$this->steps % 512 === 0 && microtime(true) > $this->deadline) {
            throw new Limit('time');
        }
        if ($this->steps > self::ROOT_STEPS) {
            $this->gap('limit', $at, 'one function with too many paths');
            throw new Limit('steps');
        }
    }

    // ---------- starting points ----------

    /** Run a function nobody known calls: parameters are what their types say. */
    private function start(Func $fn): void
    {
        $action = $this->isAction($fn);
        $args = [];
        foreach ($fn->node->getParams() as $p) {
            $name = is_string($p->var->name ?? null) ? $p->var->name : '';
            $v = $this->typed($p->type, $fn->cls, $name);
            $text = $p->type === null || ($p->type instanceof Node\Identifier && $p->type->toLowerString() === 'string')
                || ($p->type instanceof Node\NullableType && $p->type->type instanceof Node\Identifier && $p->type->type->toLowerString() === 'string');
            if ($action && $text && !$v->req) {
                $v = $this->source([$fn->file, $p->getStartLine() + $fn->base], "route parameter \$$name");
            }
            $args[] = $v;
        }
        $self = $fn->self ?? ($fn->cls !== null ? $this->ready($this->instance($fn->cls)) : null);
        $result = $this->invoke($fn, $args, $self, null);
        if ($action || $fn->node instanceof Expr\Closure || $fn->node instanceof Expr\ArrowFunction) {
            // a controller's text answer is HTML; only when it was joined to markup, to be sure
            $line = [$fn->file, $fn->node->getEndLine() + $fn->base];
            $html = array_filter($result->t, fn($t) => $t->html !== null);
            if ($html && $action) {
                $this->sinkHtml(Value::tainted($html), $html[array_key_first($html)]->html, '', 'returned as the page', $line);
            }
        }
    }

    private function isAction(Func $fn): bool
    {
        if (!$fn->node instanceof Stmt\ClassMethod || !$fn->node->isPublic() || $fn->cls === null || str_starts_with($fn->name, '__') && $fn->name !== '__invoke') {
            return false;
        }
        foreach ($fn->node->attrGroups as $g) {
            foreach ($g->attrs as $a) {
                if ($a->name->getLast() === 'Route') {
                    return true;
                }
            }
        }
        if (str_contains((string) $fn->node->getDocComment()?->getText(), '@Route(')) {
            return true;
        }
        $short = strtolower(substr(strrchr("\\$fn->cls", '\\'), 1));
        return isset($this->index->routed["$short::" . strtolower($fn->name)]);
    }

    /** What a declared type says about a value. */
    public function typed(Node|string|null $type, ?string $near, string $name = ''): Value
    {
        if ($type instanceof Node\NullableType) {
            return $this->typed($type->type, $near, $name);
        }
        if ($type instanceof Node\UnionType || $type instanceof Node\IntersectionType) {
            $all = array_filter($type->types, fn($t) => !$t instanceof Node\Identifier || !in_array($t->toLowerString(), ['null', 'false'], true));
            $first = array_values($all)[0] ?? null;
            $v = $this->typed($first, $near, $name);
            return $v->num && count($all) > 1 && array_filter($all, fn($t) => !$this->typed($t, $near)->num) ? new Value() : $v;
        }
        $text = is_string($type) ? $type : ($type instanceof Node\Name || $type instanceof Node\Identifier ? $type->toString() : '');
        $low = strtolower($text);
        if (in_array($low, ['int', 'float', 'bool', 'integer', 'boolean', 'true', 'false'], true)) {
            return Value::number();
        }
        if (in_array($low, ['', 'string', 'array', 'mixed', 'null', 'callable', 'iterable', 'object', 'void', 'never'], true)) {
            return $low === '' || $low === 'mixed' || $low === 'object' ? $this->byName($name) : new Value();
        }
        if (in_array($low, ['self', 'static', '$this'], true)) {
            return $near === null ? new Value() : $this->instance($near);
        }
        return $this->instance($text);
    }

    private function byName(string $name): Value
    {
        $v = new Value();
        $v->req = (bool) preg_match(Names::REQUEST_NAME, $name);
        return $v;
    }

    /** An object of this class, as its constructor leaves it when nobody known calls it. */
    public function instance(string $class): Value
    {
        $info = $this->index->class($class);
        if ($info === null) {
            $v = new Value();
            $v->req = (bool) preg_match(Names::REQUEST_CLASS, $class);
            $v->ext = $v->req ? '' : $class;
            return $v;
        }
        $out = Value::of($info->name);
        $out->pending = true;
        if ($this->index->isA($info->name, Names::REQUEST_CLASS)) {
            $out->req = $out->req || $this->outside($info->name, Names::REQUEST_CLASS);
            $out->limited += $this->rulesOf($info->name);
        }
        return $out;
    }

    /** Follow the object's constructor, the first time the object is used. */
    private function ready(Value $v): Value
    {
        if ($v->pending) {
            $v->pending = false;
            $found = $this->index->method($v->cls, '__construct');
            if ($found !== null && $found[0]->stmts !== null && ($found[0]->params || $found[0]->stmts)) {
                $args = array_map(fn($p) => $this->typed($p->type, $found[1]->name, is_string($p->var->name ?? null) ? $p->var->name : ''), $found[0]->params);
                $this->invoke(new Func($found[0], $found[1]->file, $found[1]->name, '__construct'), $args, $v, null);
            }
        }
        return $v;
    }

    /** A class of the repo built on one it doesn't hold, such as a Laravel form request. */
    private function outside(string $class, string $pattern, int $depth = 0): bool
    {
        $info = $this->index->class($class);
        if ($info === null) {
            return (bool) preg_match($pattern, $class);
        }
        foreach ($depth < 10 ? [...$info->parents, ...$info->interfaces] : [] as $p) {
            if ($this->outside($p, $pattern, $depth + 1)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<string, bool> fields a form request's rules() keeps to a list, a number and so on */
    private function rulesOf(string $class): array
    {
        $rules = $this->index->method($class, 'rules');
        foreach ($rules ? $rules[0]->stmts ?? [] : [] as $s) {
            if ($s instanceof Stmt\Return_ && $s->expr instanceof Expr\Array_) {
                return $this->limits($s->expr);
            }
        }
        return [];
    }

    private function limits(Expr\Array_ $rules): array
    {
        $out = [];
        foreach ($rules->items as $item) {
            if ($item?->key instanceof Scalar\String_) {
                $said = '';
                foreach ((new \PhpParser\NodeFinder())->findInstanceOf($item->value, Scalar\String_::class) as $s) {
                    $said .= "|$s->value";
                }
                $listed = (new \PhpParser\NodeFinder())->findFirst($item->value, fn($n) => $n instanceof Expr\StaticCall
                    && $n->class instanceof Node\Name && $n->class->getLast() === 'Rule' && $n->name instanceof Node\Identifier && $n->name->toString() === 'in');
                if ($listed || preg_match('/\|(?:in:|integer|numeric|int\b|uuid|ulid|date|boolean|bool\b|alpha\b|alpha_num|alpha_dash|digits|decimal)/', $said)) {
                    $out[$item->key->value] = true;
                }
            }
        }
        return $out;
    }

    public function source(array $at, string $text): Value
    {
        $this->made++;
        $t = new Taint($at[0], $at[1], $text);
        return Value::tainted([$t->key() => $t]);
    }

    public function gap(string $reason, array $at, string $detail): void
    {
        $key = "$reason|$at[0]|$at[1]";
        if (!isset($this->gaps[$key])) {
            if (count($this->gaps) >= self::GAPS) {
                $this->moreGaps = true;
                return;
            }
            $this->gaps[$key] = ['reason' => $reason, 'file' => $at[0], 'line' => $at[1], 'detail' => substr(preg_replace('/[^\w$.:\\\\>()-]+/', ' ', $detail), 0, 80)];
        }
    }

    // ---------- functions ----------

    /** @param array<int|string, Value> $args by position or by name */
    public function invoke(Func $fn, array $args, ?Value $self, ?array $at): Value
    {
        $id = spl_object_id($fn->node);
        $this->now[$id] = true;
        $tainted = false;
        foreach ($args as $a) {
            $tainted = $tainted || $a->deep();
        }
        if (in_array($id, $this->stack, true)) {
            $tainted && $this->gap('recursion', $at ?? [$fn->file, $fn->node->getStartLine()], "$fn->name calls itself");
            return new Value();
        }
        if (count($this->stack) >= self::DEPTH) {
            $tainted && $this->gap('limit', $at ?? [$fn->file, $fn->node->getStartLine()], 'calls nested too deeply');
            return new Value();
        }
        $sig = "$id|" . implode(',', array_map(fn($k, $a) => "$k=" . $a->signature(), array_keys($args), $args)) . '|' . ($self?->signature() ?? '');
        foreach ($fn->vars as $k => $v) {
            $sig .= "|$k=" . $v->signature();
        }
        if (isset($this->memo[$sig])) {
            return $this->memo[$sig];
        }
        if ($self !== null && $self->pending && $fn->name !== '__construct') {
            $this->ready($self);
        }
        $tainted = $tainted || $self?->deep();
        $seen = $id . ($tainted ? 't' : '');
        $this->visits[$seen] = ($this->visits[$seen] ?? 0) + 1;
        if ($this->visits[$seen] > ($tainted ? self::VISITS : self::CLEAN_VISITS)) {
            $tainted && $this->gap('limit', $at ?? [$fn->file, $fn->node->getStartLine()], "$fn->name called with too many different values");
            return new Value();
        }
        $writes = $this->writes;
        $made = $this->made;
        $s = new Scope($fn->file, $fn->name, $fn->base);
        $s->self = $self;
        $s->cls = $fn->cls;
        $s->fn = $fn;
        $s->vars = $fn->vars;
        $this->stack[] = $id;
        try {
            $what = "into $fn->name()";
            $given = $at === null ? $args : array_map(fn($a) => $a->map(function ($t) use ($at, $what) {
                $t = $t->step($at, $what);
                $t->hops++;
                return $t;
            }), $args);
            foreach ($fn->node->getParams() as $i => $p) {
                $name = is_string($p->var->name ?? null) ? $p->var->name : '';
                if ($p->variadic) {
                    $v = new Value();
                    foreach (array_slice($given, $i, null, true) as $rest) {
                        $v->el = Value::join($v->el, $rest);
                    }
                } else {
                    $v = $given[$i] ?? $given[$name] ?? null;
                    if ($v === null) {
                        $v = $p->default !== null ? $this->ev($p->default, $s) : new Value();
                    }
                    $v = $this->narrow($v, $p->type, $fn->cls, $name);
                }
                $s->vars[$name] = $v;
                if ($p->flags !== 0 && $self !== null) {
                    $this->setProp($self, $name, $v, [$fn->file, $p->getStartLine() + $fn->base]);
                }
            }
            if ($fn->node instanceof Expr\ArrowFunction) {
                $s->ret = $this->ev($fn->node->expr, $s);
            } else {
                $this->block($fn->node->getStmts() ?? [], $s);
            }
            $result = $this->narrow($s->ret ?? new Value(), $fn->node->getReturnType(), $fn->cls, '');
            if ($at !== null) {
                $end = [$fn->file, $fn->node->getStartLine() + $fn->base];
                $result = $result->map(fn($t) => count($t->steps) && end($t->steps)['what'] === "returned by $fn->name()" ? $t : $this->hopped($t->step($end, "returned by $fn->name()")));
            }
        } finally {
            array_pop($this->stack);
        }
        if (preg_match(Names::SQL_QUOTE, $fn->name)) { // the repo's own quoting function: for a person to judge
            $result = $this->quoted($result);
        }
        if ($writes === $this->writes || (!$tainted && $made === $this->made && !$result->deep())) {
            if (count($this->memo) < 200000) {
                $this->memo[$sig] = $result;
            }
        }
        return $result;
    }

    private function hopped(Taint $t): Taint
    {
        $t->hops++;
        return $t;
    }

    /** A declared type limits what a value can be: an int parameter holds no text. */
    private function narrow(Value $v, Node|null $type, ?string $near, string $name): Value
    {
        if ($type === null) {
            return !$v->isObject() && !$v->deep() && $name !== '' && preg_match(Names::REQUEST_NAME, $name) && $v->str === null && !$v->num ? $this->byName($name) : $v;
        }
        $said = $this->typed($type, $near, '');
        if ($type instanceof Node\UnionType && !$v->isObject()
            && array_filter($type->types, fn($t) => $t instanceof Node\Identifier && in_array($t->toLowerString(), ['string', 'array', 'mixed', 'iterable'], true))) {
            return $v; // `Message|string`: what came in is the text
        }
        if ($said->num) {
            return $v->num ? $v : $said;
        }
        if (!$v->isObject() && $said->isObject()) {
            $said->t = $v->t;
            return $said;
        }
        return $v;
    }

    /** @param list<Stmt> $code; true: nothing after it runs */
    public function block(array $code, Scope $s): bool
    {
        foreach ($code as $x) {
            if ($this->stmt($x, $s)) {
                return true;
            }
        }
        return false;
    }

    public function at(Node $n, Scope $s): array
    {
        return [$s->file, $n->getStartLine() + $s->base];
    }

    /** Run each branch from the same variables, then join those of the ones that go on. */
    private function branches(Scope $s, array $runs): bool
    {
        [$vars, $guards, $page] = [$s->vars, $s->guards, $s->page];
        $ends = [];
        $pages = [];
        foreach ($runs as $run) {
            [$s->vars, $s->guards, $s->page] = [$vars, $guards, $page];
            if (!$run()) {
                foreach (array_diff_key($s->guards, $guards) as $k => $_) { // `if ($x !== '') { $x = clean($x); }`
                    if (isset($s->vars[substr($k, 1)])) {
                        $s->vars[substr($k, 1)] = $this->read($s->vars[substr($k, 1)], $k, $s);
                    }
                }
                $ends[] = [$s->vars, $s->guards];
                $pages[] = $s->page;
            }
        }
        [$s->vars, $s->guards, $s->page] = [$vars, $guards, $pages[0] ?? $page];
        if (!$ends) {
            return true;
        }
        if (count($ends) === 1) {
            [$s->vars, $s->guards] = $ends[0];
            return false;
        }
        $joined = [];
        foreach ($ends as [$one]) {
            foreach ($one as $k => $v) {
                $joined[$k] = isset($joined[$k]) ? Value::join($joined[$k], $v) : $v;
            }
        }
        // set in some branches only: it may also be unset, which is no text
        $s->vars = $joined;
        $s->guards = array_intersect_key(...array_column($ends, 1));
        return false;
    }

    private function loop(Scope $s, callable $body): void
    {
        for ($i = 0; $i < 3; $i++) {
            $before = array_map(fn($v) => count($v->deep()), $s->vars);
            $this->branches($s, [fn() => $body() && false, fn() => false]);
            if ($before == array_intersect_key(array_map(fn($v) => count($v->deep()), $s->vars), $before) && count($s->vars) === count($before)) {
                break;
            }
        }
    }

    private function stmt(Stmt $n, Scope $s): bool
    {
        $this->tick([$s->file, $n->getStartLine()]);
        switch (true) {
            case $n instanceof Stmt\Expression:
                $this->ev($n->expr, $s);
                return $n->expr instanceof Expr\Throw_ || $n->expr instanceof Expr\Exit_;
            case $n instanceof Stmt\Echo_:
                foreach ($n->exprs as $e) {
                    $this->output($this->ev($e, $s), $this->at($e, $s), $s, 'printed', $e);
                }
                return false;
            case $n instanceof Stmt\InlineHTML:
                $s->page = substr($s->page . $n->value, -6000);
                return false;
            case $n instanceof Stmt\Return_:
                $v = $n->expr ? $this->ev($n->expr, $s) : new Value();
                $s->ret = Value::join($s->ret, $v);
                return true;
            case $n instanceof Stmt\If_:
                return $this->ifs($n, $s);
            case $n instanceof Stmt\Foreach_:
                $over = $this->ev($n->expr, $s);
                $this->loop($s, function () use ($n, $s, $over) {
                    $this->bind($n->valueVar, $over->isObject() ? $this->iterated($over) : $over->element(), $s);
                    if ($n->keyVar) {
                        $this->bind($n->keyVar, $this->names($over), $s);
                    }
                    return $this->block($n->stmts, $s);
                });
                $this->rewritten($n, $over, $s);
                return false;
            case $n instanceof Stmt\For_:
                foreach ($n->init as $e) {
                    $this->ev($e, $s);
                }
                $this->loop($s, function () use ($n, $s) {
                    foreach ($n->cond as $e) {
                        $this->ev($e, $s);
                    }
                    $end = $this->block($n->stmts, $s);
                    foreach ($n->loop as $e) {
                        $this->ev($e, $s);
                    }
                    return $end;
                });
                return false;
            case $n instanceof Stmt\While_:
                $this->loop($s, function () use ($n, $s) {
                    $this->ev($n->cond, $s);
                    return $this->block($n->stmts, $s);
                });
                return false;
            case $n instanceof Stmt\Do_:
                $end = $this->block($n->stmts, $s);
                $this->ev($n->cond, $s);
                return $end;
            case $n instanceof Stmt\Switch_:
                return $this->switches($n, $s);
            case $n instanceof Stmt\TryCatch:
                $runs = [fn() => $this->block($n->stmts, $s)];
                foreach ($n->catches as $c) {
                    $runs[] = function () use ($c, $s) {
                        if (is_string($c->var->name ?? null)) {
                            $s->vars[$c->var->name] = new Value();
                        }
                        return $this->block($c->stmts, $s);
                    };
                }
                $end = $this->branches($s, $runs);
                return ($n->finally ? $this->block($n->finally->stmts, $s) : false) || $end;
            case $n instanceof Stmt\Unset_:
                foreach ($n->vars as $v) {
                    if ($v instanceof Expr\Variable && is_string($v->name)) {
                        unset($s->vars[$v->name]);
                    }
                }
                return false;
            case $n instanceof Stmt\Global_:
                foreach ($n->vars as $v) {
                    if ($v instanceof Expr\Variable && is_string($v->name)) {
                        $s->vars[$v->name] = $this->globals[$v->name] ?? new Value();
                    }
                }
                return false;
            case $n instanceof Stmt\Static_:
                foreach ($n->vars as $v) {
                    $s->vars[$v->var->name] = $v->default ? $this->ev($v->default, $s) : new Value();
                }
                return false;
            case $n instanceof Stmt\Continue_:
            case $n instanceof Stmt\Break_:
                return false; // what follows is looked at too
            case $n instanceof Stmt\Block:
            case $n instanceof Stmt\Namespace_:
                return $this->block($n->stmts ?? [], $s);
            case $n instanceof Stmt\Declare_:
                return $this->block($n->stmts ?? [], $s);
            default:
                return false;
        }
    }

    /** The keys of a list a request filled: names of fields, which a form rarely lets anyone choose. */
    private function names(Value $of): Value
    {
        return !$of->t ? new Value() : Value::tainted($of->t)->map(function ($t) {
            $t = clone $t;
            $t->name = true;
            return $t;
        });
    }

    private function iterated(Value $over): Value
    {
        if ($over->el !== null || $over->t) {
            return Value::join($over->el, $over->t ? Value::tainted($over->t) : null) ?? new Value();
        }
        return new Value();
    }

    /** `foreach ($list as $k => $x) { $list[$k] = clean($x); }`: every element is the new one. */
    private function rewritten(Stmt\Foreach_ $n, Value $over, Scope $s): void
    {
        if ($n->byRef || !$n->expr instanceof Expr\Variable || !$n->keyVar instanceof Expr\Variable || $over->isObject()) {
            return;
        }
        $to = self::key(new Expr\ArrayDimFetch($n->expr, $n->keyVar));
        foreach ($n->stmts as $x) {
            $set = $x instanceof Stmt\Expression ? $x->expr : null;
            if ($to !== null && $set instanceof Expr\Assign && self::key($set->var) === $to) {
                $s->vars[$n->expr->name] = $over;
                $new = new Value();
                $new->el = $this->ev($set->expr, $s);
                $s->vars[$n->expr->name] = $new;
                return;
            }
            $leaves = fn($y) => $y instanceof Stmt\Continue_ || $y instanceof Stmt\Break_ || $y instanceof Stmt\Goto_ || $y instanceof Stmt\TryCatch;
            if ((new \PhpParser\NodeFinder())->findFirst($x, $leaves) !== null) {
                return; // some elements may keep their old value
            }
        }
    }

    private function ifs(Stmt\If_ $n, Scope $s): bool
    {
        $arms = [[$n->cond, $n->stmts], ...array_map(fn($e) => [$e->cond, $e->stmts], $n->elseifs)];
        if (!$n->elseifs && ($flag = $this->flag($n->cond, $s)) !== null) { // `if ($quoted)`, called with true
            return $this->block($flag ? $n->stmts : $n->else?->stmts ?? [], $s);
        }
        $runs = [];
        $not = [];
        foreach ($arms as [$cond, $body]) {
            $earlier = $not;
            $runs[] = function () use ($cond, $body, $s, $earlier) {
                $s->guards += $earlier;
                $this->ev($cond, $s);
                $s->guards += $this->tested($cond, true, $s);
                return $this->block($body, $s);
            };
            $not += $this->tested($cond, false, $s);
        }
        $runs[] = function () use ($n, $s, $not, $arms) {
            $s->guards += $not;
            if (!$n->elseifs) {
                $this->ev($arms[0][0], $s);
            }
            return $n->else ? $this->block($n->else->stmts, $s) : false;
        };
        return $this->branches($s, $runs);
    }

    /** A variable the code itself set to true or false. A property isn't one: others can set it. */
    private function flag(Expr $n, Scope $s): ?bool
    {
        if ($n instanceof Expr\BooleanNot) {
            $is = $this->flag($n->expr, $s);
            return $is === null ? null : !$is;
        }
        return $n instanceof Expr\Variable ? $this->ev($n, $s)->bool : null;
    }

    private function switches(Stmt\Switch_ $n, Scope $s): bool
    {
        $on = $this->ev($n->cond, $s);
        $key = self::key($n->cond);
        $runs = [];
        $default = false;
        foreach ($n->cases as $i => $case) {
            $default = $default || $case->cond === null;
            $runs[] = function () use ($n, $i, $case, $s, $key) {
                if ($case->cond !== null) {
                    $this->ev($case->cond, $s);
                    if ($key !== null && $this->constant($case->cond)) {
                        $s->guards[$key] = true;
                    }
                }
                for ($j = $i; $j < count($n->cases); $j++) { // falls through until a break
                    foreach ($n->cases[$j]->stmts as $x) {
                        if ($x instanceof Stmt\Break_) {
                            return false;
                        }
                        if ($this->stmt($x, $s)) {
                            return true;
                        }
                    }
                    if ($n->cases[$j]->stmts) {
                        return false;
                    }
                }
                return false;
            };
        }
        if (!$default) {
            $runs[] = fn() => false;
        }
        return $this->branches($s, $runs);
    }

    // ---------- tests the code makes before it uses a value ----------

    /** A name for an expression that means the same value when read again. */
    public static function key(?Node $n): ?string
    {
        if ($n instanceof Expr\Variable && is_string($n->name)) {
            return "\$$n->name";
        }
        if (($n instanceof Expr\PropertyFetch || $n instanceof Expr\NullsafePropertyFetch) && $n->name instanceof Node\Identifier) {
            $on = self::key($n->var);
            return $on === null ? null : "$on->{$n->name}";
        }
        if ($n instanceof Expr\ArrayDimFetch && ($n->dim instanceof Scalar\String_ || $n->dim instanceof Scalar\Int_)) {
            $on = self::key($n->var);
            return $on === null ? null : "{$on}[{$n->dim->value}]";
        }
        if ($n instanceof Expr\ArrayDimFetch && $n->dim) {
            $on = self::key($n->var);
            $dim = self::key($n->dim);
            return $on === null || $dim === null ? null : "{$on}[{$dim}]";
        }
        return null;
    }

    private function constant(Node $n): bool
    {
        return $n instanceof Scalar\String_ || $n instanceof Scalar\Int_ || $n instanceof Expr\ClassConstFetch
            || $n instanceof Expr\ConstFetch;
    }

    /** What is limited to values the code fixes when `$cond` is `$yes`. @return array<string, bool> */
    private function tested(Node $cond, bool $yes, Scope $s): array
    {
        if ($cond instanceof Expr\BooleanNot) {
            return $this->tested($cond->expr, !$yes, $s);
        }
        if ($cond instanceof Expr\BinaryOp\BooleanAnd || $cond instanceof Expr\BinaryOp\LogicalAnd) {
            return $yes ? $this->tested($cond->left, true, $s) + $this->tested($cond->right, true, $s)
                : array_intersect_key($this->tested($cond->left, false, $s), $this->tested($cond->right, false, $s));
        }
        if ($cond instanceof Expr\BinaryOp\BooleanOr || $cond instanceof Expr\BinaryOp\LogicalOr) {
            return $yes ? array_intersect_key($this->tested($cond->left, true, $s), $this->tested($cond->right, true, $s))
                : $this->tested($cond->left, false, $s) + $this->tested($cond->right, false, $s);
        }
        $same = $cond instanceof Expr\BinaryOp\Identical || $cond instanceof Expr\BinaryOp\Equal;
        $other = $cond instanceof Expr\BinaryOp\NotIdentical || $cond instanceof Expr\BinaryOp\NotEqual;
        if ($same || $other) {
            if ($same === $yes) {
                foreach ([[$cond->left, $cond->right], [$cond->right, $cond->left]] as [$a, $b]) {
                    if ($this->constant($b) && ($k = self::key($a)) !== null) {
                        return [$k => true];
                    }
                }
            }
            // preg_match(...) === 1, in_array(...) === false
            foreach ([[$cond->left, $cond->right], [$cond->right, $cond->left]] as [$call, $b]) {
                if ($call instanceof Expr\FuncCall && $this->constant($b)) {
                    $on = $b instanceof Expr\ConstFetch ? $b->name->toLowerString() === 'true' : ($b instanceof Scalar\Int_ && $b->value === 1);
                    return $this->tested($call, $same === ($yes === $on), $s);
                }
            }
            return [];
        }
        if ($cond instanceof Expr\Instanceof_ && $yes && ($k = self::key($cond->expr)) !== null && !$this->ev($cond->expr, $s)->isObject()) {
            return [$k => true]; // an object, not the text of a request
        }
        if ($cond instanceof Expr\Isset_ && $yes) { // isset(self::LIST[$x])
            foreach ($cond->vars as $v) {
                if ($v instanceof Expr\ArrayDimFetch && $v->dim && ($k = self::key($v->dim)) !== null && !$this->ev($v->var, $s)->deep()) {
                    return [$k => true];
                }
            }
        }
        if (!$yes && $cond instanceof Expr\FuncCall && $cond->name instanceof Node\Name && !$cond->isFirstClassCallable()
            && $cond->name->toLowerString() === 'preg_match' && isset($cond->getArgs()[1])
            && $cond->getArgs()[0]->value instanceof Scalar\String_ && ($k = self::key($cond->getArgs()[1]->value)) !== null) {
            // `/[^a-z0-9_]/` found nothing: only letters, digits and a few harmless signs are left
            return preg_match('~^(.)\[\^([\w\s\\\\.:-]*)\][+*]?\1[a-zA-Z]*$~', $cond->getArgs()[0]->value->value, $m)
                && !preg_match('/\\\\[SWD]/', $m[2]) && !str_ends_with($cond->getArgs()[0]->value->value, '*' . $m[1]) ? [$k => true] : [];
        }
        if ($yes && ($cond instanceof Expr\MethodCall || $cond instanceof Expr\StaticCall || $cond instanceof Expr\FuncCall)
            && ($cond->name instanceof Node\Identifier || $cond->name instanceof Node\Name) && !$cond->isFirstClassCallable()
            && preg_match('/^is_?(?:valid|allowed|safe|known)|^(?:check|verify|valid)\w*(?:signature|hmac)/i', $cond->name->toString())) {
            $k = isset($cond->getArgs()[0]) ? self::key($cond->getArgs()[0]->value) : null;
            return $k === null ? [] : [$k => true];
        }
        if (!$yes || !$cond instanceof Expr\FuncCall || !$cond->name instanceof Node\Name || $cond->isFirstClassCallable()) {
            return [];
        }
        $name = strtolower($cond->name->getLast());
        $args = $cond->getArgs();
        $k = isset($args[0]) ? self::key($args[0]->value) : null;
        if (in_array($name, ['in_array', 'array_key_exists', 'key_exists'], true) && $k !== null && isset($args[1])) {
            return $this->ev($args[1]->value, $s)->deep() ? [] : [$k => true];
        }
        if (in_array($name, ['is_numeric', 'is_int', 'is_integer', 'is_float', 'is_bool', 'ctype_digit', 'ctype_alnum', 'ctype_alpha', 'ctype_xdigit'], true) && $k !== null) {
            return [$k => true];
        }
        if ($name === 'preg_match' && isset($args[1]) && ($k = self::key($args[1]->value)) !== null && $args[0]->value instanceof Scalar\String_) {
            // anchored at both ends, and only from letters, digits and a few harmless signs
            if (preg_match('~^(.)(?:\^|\\\\A)(.*)(?:\$|\\\\z|\\\\Z)\1[a-zA-Z]*$~s', $args[0]->value->value, $m)
                && !preg_match('/(?<!\\\\)\.|[\'"<>`]|\\\\[sSWD]|\[\^/', $m[2])) {
                return [$k => true];
            }
        }
        return [];
    }

    private function read(Value $v, ?string $key, Scope $s): Value
    {
        if ($key !== null && isset($s->guards[$key]) && $v->t) {
            return $v->map(function ($t) {
                $t = clone $t;
                $t->checked = true;
                return $t;
            });
        }
        return $v;
    }

    // ---------- assignment ----------

    public function bind(Node $to, Value $v, Scope $s): void
    {
        if (($k = self::key($to)) !== null) {
            foreach ($s->guards as $g => $_) {
                if ($g === $k || str_starts_with($g, "$k->") || str_starts_with($g, "{$k}[") || str_contains($g, "[$k")) {
                    unset($s->guards[$g]);
                }
            }
        }
        if ($to instanceof Expr\Variable) {
            if (is_string($to->name)) {
                $s->vars[$to->name] = $v;
                if ($s->top) {
                    $this->globals[$to->name] = $v;
                }
            } else {
                $this->ev($to->name, $s);
            }
        } elseif ($to instanceof Expr\List_ || $to instanceof Expr\Array_) {
            foreach ($to->items as $i => $item) {
                if ($item !== null) {
                    $key = $item->key instanceof Scalar\String_ || $item->key instanceof Scalar\Int_ ? (string) $item->key->value : (string) $i;
                    $this->bind($item->value, $this->index_($v, $key), $s);
                }
            }
        } elseif ($to instanceof Expr\ArrayDimFetch) {
            $dim = $to->dim ? $this->ev($to->dim, $s) : null;
            $old = $this->ev($to->var, $s);
            if ($old->isObject()) {
                $old->el = Value::join($old->el, $v);
                $this->writes++;
                return;
            }
            $new = clone $old;
            $new->num = false;
            $new->str = $new->text = null;
            if ($dim?->str !== null) {
                $new->f = $new->f ?? [];
                $new->f[$dim->str] = $v;
            } else {
                $new->el = Value::join($new->el, $v);
            }
            $this->bind($to->var, $new, $s);
        } elseif (($to instanceof Expr\PropertyFetch || $to instanceof Expr\NullsafePropertyFetch)) {
            $on = $this->ev($to->var, $s);
            if ($to->name instanceof Node\Identifier) {
                $this->setProp($on, $to->name->toString(), $v, $this->at($to, $s));
            }
        } elseif ($to instanceof Expr\StaticPropertyFetch && $to->name instanceof Node\VarLikeIdentifier) {
            $key = strtolower((string) $this->className($to->class, $s)) . '::' . $to->name->toString();
            $this->writes++;
            $this->statics[$key] = Value::join($this->statics[$key] ?? null, $v);
        }
    }

    public function setProp(Value $on, string $name, Value $v, array $at): void
    {
        if (isset($on->f[$name]) && ($on->f[$name] === $v || $on->f[$name]->signature() === $v->signature())) {
            return;
        }
        $this->writes++;
        if ($v->deep() && count($this->stack) <= 1 && $on->cls !== null) {
            $this->gap('stored', $at, "kept in \$this->$name for later");
        }
        $on->f ??= [];
        $on->f[$name] = $v;
    }

    /** `$v[$key]` */
    private function index_(Value $v, ?string $key, ?array $at = null): Value
    {
        if ($key !== null && isset($v->f[$key])) {
            return $v->f[$key];
        }
        $out = $v->el;
        if ($v->t) {
            $out = Value::join($out, Value::tainted($v->t));
            if ($key !== null && isset($v->limited[$key])) {
                $out = $out->map(function ($t) {
                    $t = clone $t;
                    $t->checked = true;
                    return $t;
                });
            }
        }
        if ($key === null) {
            foreach ($v->f ?? [] as $x) {
                $out = Value::join($out, $x);
            }
        }
        return $out ?? new Value();
    }

    // ---------- text ----------

    /** Text made of pieces, in order. */
    private function build(array $pieces, array $at, Scope $s): Value
    {
        $v = new Value();
        $all = '';
        $fixed = '';
        $exact = true;
        foreach ($pieces as $p) {
            $exact = $exact && $p->str !== null;
            $fixed .= ' ' . str_replace("\x01", ' ', $p->skeleton());
        }
        $sqlish = (bool) preg_match(Names::SQL_WORDS, $fixed);
        $markup = (bool) preg_match(Names::HTML, $fixed);
        $has = trim($fixed) !== '' && trim($fixed) !== '0';
        $numbers = true;
        $settled = false;
        foreach ($pieces as $p) {
            $why = '';
            if ($p->esc !== '' && $p->str === null) {
                $settled = $settled || Place::isAttribute($all);
                $why = Place::wrong($p->esc, $all);
                if ($why !== '') {
                    $this->place($at, $why);
                }
            }
            foreach ($p->t + ($p->el?->t ?? []) as $t) {
                $n = clone $t;
                if ($has) {
                    if ($n->sql === null || ($sqlish && !$n->sqlish)) {
                        $n->sql = [$at[0], $at[1], end($this->stack) ?: 0];
                        $n->sqlish = $sqlish;
                        $n = $sqlish ? $n->step($at, 'joined to SQL text') : $n;
                    }
                    if ($markup && $n->html === null) {
                        $n->html = $at;
                        $n = $n->step($at, 'joined to HTML');
                    }
                }
                if ($n->esc !== '' && $t->html === null) {
                    $bad = Place::wrong($n->esc, $all);
                    $n->wrong = $bad ?: $n->wrong;
                    if ($n->html === null && Place::isAttribute($all)) { // its place is settled here
                        $n->html = $at;
                    }
                }
                if (count($v->t) < 8) {
                    $v->t[$n->key()] = $n;
                }
            }
            $all = substr($all . $p->skeleton(), -4000);
            $numbers = $numbers && $p->num;
        }
        $v->text = $all;
        if ($exact) {
            $v->str = $all;
        }
        // escaped pieces and fixed text without markup: still escaped
        if (!$exact && !$markup && !$settled) {
            $kinds = array_unique(array_map(fn($p) => $p->esc, array_filter($pieces, fn($p) => $p->str === null && !$p->num)));
            $v->esc = count($kinds) === 1 ? reset($kinds) : '';
        }
        return $v;
    }

    private function place(array $at, string $why): void
    {
        $this->places["$at[0]:$at[1]"] ??= ['file' => $at[0], 'line' => $at[1], 'why' => ltrim($why, '?'), 'sure' => $why[0] !== '?'];
    }

    public function escape(Value $v, string $how, array $at): Value
    {
        $out = $v->num ? Value::number() : $v->map(function ($t) use ($how, $at) {
            $t = $t->step($at, 'HTML-escaped');
            $t->esc = $how;
            $t->wrong = '';
            $t->html = null;
            return $t;
        });
        $out = clone $out;
        if ($out->str === null && !$out->num) {
            $out->esc = $how;
            $out->text = null;
        }
        return $out;
    }

    // ---------- where values must not arrive ----------

    /** Text sent to the browser at this point of the page. */
    public function output(Value $v, array $at, Scope $s, string $how, ?Node $n = null, bool $auto = false): void
    {
        if ($n !== null && !$auto) {
            $key = "$at[0]:$at[1]";
            if ($v->esc === '') {
                $this->numbers[$key] = ($this->numbers[$key] ?? true) && $v->num;
            }
        }
        if ($v->esc !== '' && $v->str === null && ($why = Place::wrong($v->esc, $s->page)) !== '') {
            $this->place($at, $why);
        }
        $this->sinkHtml($v, $at, $s->page, $how);
        $s->page = substr($s->page . $v->skeleton(), -6000);
    }

    public function sinkHtml(Value $v, array $at, string $page, string $how, ?array $sink = null): void
    {
        if ($this->plain) {
            return;
        }
        foreach ($v->t as $t) {
            $why = 'without HTML escaping';
            if ($t->esc !== '') {
                $bad = $t->wrong ?: ($t->html === null ? Place::wrong($t->esc, $page) : '');
                if ($bad === '') {
                    continue;
                }
                if ($bad[0] === '?') { // often fine: listed for a person, not called a likely bug
                    $this->place($at, substr($bad, 1) . ' from a request');
                    if (!$this->strict) {
                        continue;
                    }
                }
                $why = 'escaped, but not for ' . ltrim($bad, '?');
            }
            $this->found('CWE-79', $t, $t->html ?? $at, $sink ?? $at, "$how $why");
        }
    }

    public function sinkSql(Value $v, array $at, string $call, bool $raw): bool
    {
        $any = false;
        foreach ($v->t + ($v->el?->t ?? []) as $t) {
            if (!$raw && ($t->sql === null || !$t->sqlish)) {
                $this->gap('maybe-not-sql', $at, "$call() given text that may not be SQL");
                continue;
            }
            $here = $t->sql === null || $t->sql[2] === (end($this->stack) ?: 0);
            $this->found('CWE-89', $t, $here ? $at : [$t->sql[0], $t->sql[1]], $at, "$call()", $here);
            $any = true;
        }
        return $any;
    }

    private function found(string $cwe, Taint $t, array $where, array $sink, string $what, bool $here = true): void
    {
        $weak = $t->checked ? 'the code tests it before it is used'
            : ($t->quoted && !$this->strict && $cwe === 'CWE-89' ? 'a quoting function returned it'
            : ($t->name ? 'it is the name of a request field, not its value' : ''));
        // text built in one place and run in another is one bug, whichever call is looked at
        $made = $cwe === 'CWE-89' && $t->sql !== null ? $t->sql : $where;
        $key = "$cwe|$made[0]|$made[1]";
        $path = $t->step($sink, $what)->steps;
        $old = $this->findings[$key] ?? null;
        if ($old === null || [$weak !== '', !$here, count($path)] < [$old['weak'] !== '', !$old['here'], count($old['path'])]) {
            $this->findings[$key] = [
                'cwe' => $cwe, 'weak' => $weak, 'here' => $here, 'file' => $where[0], 'line' => $where[1],
                'source' => ['file' => $t->file, 'line' => $t->line, 'text' => $t->text],
                'sink' => ['file' => $sink[0], 'line' => $sink[1], 'text' => $what],
                'hops' => $t->hops, 'path' => $path,
            ];
        }
    }

    // ---------- expressions ----------

    public function textOf(Node $n, Scope $s): string
    {
        $from = $n->getStartFilePos();
        $code = $this->index->compiled[$s->file] ?? $this->index->text[$s->file] ?? '';
        $text = $from < 0 ? '' : substr($code, $from, min(120, $n->getEndFilePos() - $from + 1));
        return trim(preg_replace('/\s+/', ' ', $text)) ?: 'request value';
    }

    public function ev(?Node $n, Scope $s): Value
    {
        if ($n === null) {
            return new Value();
        }
        $this->tick([$s->file, $n->getStartLine()]);
        switch (true) {
            case $n instanceof Scalar\String_:
                return Value::known($n->value);
            case $n instanceof Scalar\Int_:
            case $n instanceof Scalar\Float_:
                $v = Value::number();
                $v->str = (string) $n->value;
                return $v;
            case $n instanceof Scalar\InterpolatedString:
                $pieces = [];
                foreach ($n->parts as $p) {
                    $pieces[] = $p instanceof Node\InterpolatedStringPart ? Value::known($p->value) : $this->ev($p, $s);
                }
                return $this->build($pieces, $this->at($n, $s), $s);
            case $n instanceof Expr\Variable:
                return $this->variable($n, $s);
            case $n instanceof Expr\Assign:
                $v = $this->ev($n->expr, $s);
                $this->bind($n->var, $v, $s);
                return $v;
            case $n instanceof Expr\AssignRef:
                $v = $this->ev($n->expr, $s);
                $this->bind($n->var, $v, $s);
                return $v;
            case $n instanceof Expr\AssignOp:
                return $this->assignOp($n, $s);
            case $n instanceof Expr\BinaryOp\Concat:
                $pieces = [];
                $this->concat($n, $s, $pieces);
                return $this->build($pieces, $this->at($n, $s), $s);
            case $n instanceof Expr\BinaryOp\Coalesce:
                return Value::join($this->ev($n->left, $s), $this->ev($n->right, $s)) ?? new Value();
            case $n instanceof Expr\BinaryOp:
                $a = $this->ev($n->left, $s);
                $b = $this->ev($n->right, $s);
                if ($n instanceof Expr\BinaryOp\Plus && ($a->f !== null || $b->f !== null || $a->el || $b->el)) {
                    return Value::join($a, $b);
                }
                return Value::number();
            case $n instanceof Expr\Ternary:
                return $this->ternary($n, $s);
            case $n instanceof Expr\Match_:
                return $this->matches($n, $s);
            case $n instanceof Expr\Array_:
                return $this->arrays($n, $s);
            case $n instanceof Expr\ArrayDimFetch:
                return $this->fetch($n, $s);
            case $n instanceof Expr\PropertyFetch:
            case $n instanceof Expr\NullsafePropertyFetch:
                return $this->property($n, $s);
            case $n instanceof Expr\StaticPropertyFetch:
                return $this->staticProp($n, $s);
            case $n instanceof Expr\ClassConstFetch:
                return $this->classConst($n, $s);
            case $n instanceof Expr\FuncCall:
                return $this->funcCall($n, $s);
            case $n instanceof Expr\MethodCall:
            case $n instanceof Expr\NullsafeMethodCall:
                return $this->methodCall($n, $s);
            case $n instanceof Expr\StaticCall:
                return $this->staticCall($n, $s);
            case $n instanceof Expr\New_:
                return $this->news($n, $s);
            case $n instanceof Expr\Closure:
            case $n instanceof Expr\ArrowFunction:
                return $this->closure($n, $s);
            case $n instanceof Expr\Cast:
                $v = $this->ev($n->expr, $s);
                if ($n instanceof Expr\Cast\Int_ || $n instanceof Expr\Cast\Double || $n instanceof Expr\Cast\Bool_) {
                    return Value::number();
                }
                return $v;
            case $n instanceof Expr\Clone_:
                return clone $this->ev($n->expr, $s);
            case $n instanceof Expr\Print_:
                $this->output($this->ev($n->expr, $s), $this->at($n, $s), $s, 'printed', $n->expr);
                return Value::number();
            case $n instanceof Expr\Exit_:
                if ($n->expr) {
                    $v = $this->ev($n->expr, $s);
                    $this->output($v, $this->at($n, $s), $s, 'printed', $n->expr);
                }
                return new Value();
            case $n instanceof Expr\Include_:
                return $this->includes($n, $s);
            case $n instanceof Expr\Isset_:
            case $n instanceof Expr\Empty_:
            case $n instanceof Expr\Instanceof_:
            case $n instanceof Expr\UnaryMinus:
            case $n instanceof Expr\UnaryPlus:
            case $n instanceof Expr\PreInc:
            case $n instanceof Expr\PreDec:
            case $n instanceof Expr\PostInc:
            case $n instanceof Expr\PostDec:
                return Value::number();
            case $n instanceof Expr\BooleanNot:
                $is = $this->ev($n->expr, $s)->bool;
                return Value::flag($is === null ? null : !$is);
            case $n instanceof Expr\BitwiseNot:
                $this->ev($n->expr, $s);
                return Value::number();
            case $n instanceof Expr\ErrorSuppress:
            case $n instanceof Expr\Throw_:
            case $n instanceof Expr\YieldFrom:
                return $this->ev($n->expr, $s);
            case $n instanceof Expr\Yield_:
                $v = new Value();
                $v->el = $this->ev($n->value, $s);
                $s->ret = Value::join($s->ret, $v);
                return new Value();
            case $n instanceof Expr\ConstFetch:
                $low = $n->name->toLowerString();
                return in_array($low, ['true', 'false', 'null'], true) ? Value::flag(['true' => true, 'false' => false][$low] ?? null) : ($low === 'php_eol' ? Value::known("\n") : new Value());
            case $n instanceof Scalar\MagicConst\Dir:
                return Value::known(dirname($s->file));
            case $n instanceof Scalar\MagicConst\File:
                return Value::known($s->file);
            case $n instanceof Expr\ShellExec:
                foreach ($n->parts as $p) {
                    $p instanceof Expr && $this->ev($p, $s);
                }
                return new Value();
            default:
                return new Value();
        }
    }

    private function variable(Expr\Variable $n, Scope $s): Value
    {
        if (!is_string($n->name)) {
            $this->ev($n->name, $s);
            return new Value();
        }
        if ($n->name === 'this') {
            return $s->self ?? new Value();
        }
        if (in_array($n->name, Names::SOURCES, true)) {
            return $this->source($this->at($n, $s), "\$$n->name");
        }
        if ($n->name === 'GLOBALS') {
            $v = new Value();
            $v->f = $this->globals;
            return $v;
        }
        $v = $s->vars[$n->name] ?? null;
        return $v === null ? $this->byName($n->name) : $this->read($v, "\$$n->name", $s);
    }

    private function assignOp(Expr\AssignOp $n, Scope $s): Value
    {
        $old = $this->ev($n->var, $s);
        $add = $this->ev($n->expr, $s);
        if ($n instanceof Expr\AssignOp\Concat) {
            $v = $this->build([$old, $add], $this->at($n, $s), $s);
        } elseif ($n instanceof Expr\AssignOp\Coalesce) {
            $v = Value::join($old, $add) ?? new Value();
        } elseif ($n instanceof Expr\AssignOp\Plus && ($old->f !== null || $add->f !== null || $old->el || $add->el)) {
            $v = Value::join($old, $add);
        } else {
            $v = Value::number();
        }
        $this->bind($n->var, $v, $s);
        return $v;
    }

    private function concat(Expr $n, Scope $s, array &$out): void
    {
        if ($n instanceof Expr\BinaryOp\Concat) {
            $this->concat($n->left, $s, $out);
            $this->concat($n->right, $s, $out);
        } else {
            $out[] = $this->ev($n, $s);
        }
    }

    private function ternary(Expr\Ternary $n, Scope $s): Value
    {
        $if = $this->ev($n->cond, $s);
        if ($n->if && ($flag = $this->flag($n->cond, $s)) !== null) {
            return $this->ev($flag ? $n->if : $n->else, $s);
        }
        $guards = $s->guards;
        $s->guards = $guards + $this->tested($n->cond, true, $s);
        $yes = $n->if ? $this->ev($n->if, $s) : $if;
        $s->guards = $guards + $this->tested($n->cond, false, $s);
        $no = $this->ev($n->else, $s);
        $s->guards = $guards;
        return Value::join($yes, $no) ?? new Value();
    }

    private function matches(Expr\Match_ $n, Scope $s): Value
    {
        $this->ev($n->cond, $s);
        $key = self::key($n->cond);
        $out = null;
        foreach ($n->arms as $arm) {
            $guards = $s->guards;
            foreach ($arm->conds ?? [] as $c) {
                $this->ev($c, $s);
                if ($key !== null && $this->constant($c)) {
                    $s->guards[$key] = true;
                }
                if (!$key) {
                    $s->guards += $this->tested($c, true, $s); // match (true) { in_array(...) => ... }
                }
            }
            $out = Value::join($out, $this->ev($arm->body, $s));
            $s->guards = $guards;
        }
        return $out ?? new Value();
    }

    private function arrays(Expr\Array_ $n, Scope $s): Value
    {
        $v = new Value();
        $v->f = [];
        $at = 0;
        foreach ($n->items as $item) {
            if ($item === null) {
                continue;
            }
            $x = $this->ev($item->value, $s);
            if ($item->unpack) {
                $v = Value::join($v, $x);
                $v->f ??= [];
                continue;
            }
            $key = $item->key ? $this->ev($item->key, $s) : null;
            if ($key === null) {
                $v->f[(string) $at++] = $x;
            } elseif ($key->str !== null) {
                $v->f[$key->str] = $x;
            } else {
                $v->el = Value::join($v->el, $x);
                $v->t += $key->t;
            }
            if (count($v->f) > 400) { // a long list: its members together
                $v->el = $v->element();
                $v->f = [];
            }
        }
        return $v;
    }

    private function fetch(Expr\ArrayDimFetch $n, Scope $s): Value
    {
        $name = $n->var instanceof Expr\Variable && is_string($n->var->name) ? $n->var->name : '';
        $dim = $n->dim ? $this->ev($n->dim, $s) : null;
        if (in_array($name, Names::SOURCES, true)) {
            return $this->read($this->source($this->at($n, $s), $this->textOf($n, $s)), self::key($n), $s);
        }
        if ($name === '_SERVER') {
            return $dim?->str !== null && preg_match(Names::SERVER, $dim->str)
                ? $this->read($this->source($this->at($n, $s), $this->textOf($n, $s)), self::key($n), $s) : new Value();
        }
        if ($n->var instanceof Expr\ArrayDimFetch && $n->var->var instanceof Expr\Variable && $n->var->var->name === '_FILES') {
            return in_array($dim?->str, ['name', 'type'], true) ? $this->source($this->at($n, $s), $this->textOf($n, $s)) : new Value();
        }
        $on = $this->ev($n->var, $s);
        if ($on->req) {
            return $this->source($this->at($n, $s), $this->textOf($n, $s));
        }
        return $this->read($this->index_($on, $dim?->str), self::key($n), $s);
    }

    private function property(Expr\PropertyFetch|Expr\NullsafePropertyFetch $n, Scope $s): Value
    {
        $on = $this->ev($n->var, $s);
        if (!$n->name instanceof Node\Identifier) {
            $this->ev($n->name, $s);
            return $on->t ? Value::tainted($on->t) : new Value();
        }
        return $this->read($this->prop($on, $n->name->toString(), $n, $s), self::key($n), $s);
    }

    public function prop(Value $on, string $name, Node $n, Scope $s): Value
    {
        $this->ready($on);
        if (isset($on->f[$name]) || isset($on->lazy[$name])) {
            return $on->f[$name] ?? $on->lazy[$name];
        }
        if ($on->cls !== null) {
            $type = $this->index->prop($on->cls, $name);
            if ($type !== null) {
                $v = $this->typed($type, $on->cls, $name);
                if ($v->isObject()) { // the same object the next time it is read
                    $on->lazy[$name] = $v;
                }
                if (!$v->isObject() && !$v->num) {
                    $default = $this->index->prop($on->cls, $name, 'defaults');
                    return $default instanceof Expr ? $this->ev($default, $s) : $v;
                }
                return $v;
            }
            $default = $this->index->prop($on->cls, $name, 'defaults');
            if ($default instanceof Expr) {
                return $this->ev($default, $s);
            }
        }
        if ($on->req) {
            if (in_array($name, Names::REQUEST_BAG, true)) {
                $v = new Value();
                $v->req = true;
                $v->bag = $name;
                return $v;
            }
            return $on->bag === '' && $on->cls === null || $on->limited ? $this->limited($this->source($this->at($n, $s), $this->textOf($n, $s)), $on, $name) : new Value();
        }
        if ($on->t) {
            return Value::tainted($on->t);
        }
        if ($on->el !== null && !$on->isObject()) {
            return $on->el;
        }
        return $this->byName($name);
    }

    private function limited(Value $v, Value $on, ?string $field): Value
    {
        if ($field !== null && isset($on->limited[$field])) {
            return $v->map(function ($t) {
                $t = clone $t;
                $t->checked = true;
                return $t;
            });
        }
        return $v;
    }

    private function className(Node $c, Scope $s): ?string
    {
        if (!$c instanceof Node\Name) {
            $v = $this->ev($c, $s);
            return $v->cls;
        }
        $low = $c->toLowerString();
        if ($low === 'self' || $low === 'static') {
            return $low === 'static' ? $s->self?->cls ?? $s->cls : $s->cls;
        }
        if ($low === 'parent') {
            return $this->index->class($s->cls)?->parents[0] ?? null;
        }
        return $c->toString();
    }

    private function staticProp(Expr\StaticPropertyFetch $n, Scope $s): Value
    {
        $class = $this->className($n->class, $s);
        if ($class === null || !$n->name instanceof Node\VarLikeIdentifier) {
            return new Value();
        }
        $name = $n->name->toString();
        $v = $this->statics[strtolower($class) . "::$name"] ?? null;
        if ($v !== null) {
            return $v;
        }
        $default = $this->index->prop($class, $name, 'defaults');
        if ($default instanceof Expr) {
            return $this->ev($default, $s);
        }
        $type = $this->index->prop($class, $name);
        return $type === null ? new Value() : $this->typed($type, $class, $name);
    }

    private function classConst(Expr\ClassConstFetch $n, Scope $s): Value
    {
        $class = $this->className($n->class, $s);
        if (!$n->name instanceof Node\Identifier || $class === null) {
            return new Value();
        }
        if ($n->name->toLowerString() === 'class') {
            return Value::known($class);
        }
        $value = $this->index->prop($class, $n->name->toString(), 'consts');
        if ($value instanceof Expr && !in_array(spl_object_id($value), $this->stack, true)) {
            $this->stack[] = spl_object_id($value); // a constant made of itself ends here
            $in = new Scope($s->file, $s->name);
            $in->cls = $class;
            $v = $this->ev($value, $in);
            array_pop($this->stack);
            return $v;
        }
        return new Value();
    }

    private function closure(Expr\Closure|Expr\ArrowFunction $n, Scope $s): Value
    {
        $vars = [];
        if ($n instanceof Expr\ArrowFunction) {
            $vars = $s->vars;
        } else {
            foreach ($n->uses as $u) {
                if (is_string($u->var->name) && isset($s->vars[$u->var->name])) {
                    $vars[$u->var->name] = $s->vars[$u->var->name];
                }
            }
        }
        $v = new Value();
        $fn = new Func($n, $s->file, $s->cls, 'a function', $vars, $n->static ? null : $s->self, $s->base);
        $v->fns = [$fn];
        if (count($this->closures) < 20000) {
            $this->closures[] = $fn;
        }
        return $v;
    }

    private function includes(Expr\Include_ $n, Scope $s): Value
    {
        $path = $this->ev($n->expr, $s);
        $known = ltrim(preg_replace('~^.*\x01~s', '', $path->skeleton()), '/');
        $file = $known === '' ? null : $this->index->file($known);
        $at = $this->at($n, $s);
        if ($file === null) {
            foreach ($s->vars as $v) {
                if ($v->deep()) {
                    $this->gap('dynamic-include', $at, 'a file named when the program runs');
                    break;
                }
            }
            return new Value();
        }
        if (Index::kind($file) !== 'php' || !isset($this->index->code[$file])) {
            return new Value();
        }
        $key = crc32($file);
        if (in_array($key, $this->stack, true) || count($this->stack) >= self::DEPTH) {
            return new Value();
        }
        return $this->page($file, $s, $at);
    }

    /** A PHP page run with this scope's variables. */
    public function page(string $file, Scope $s, ?array $at): Value
    {
        $in = new Scope($file, $file);
        $in->vars = $s->vars;
        if ($at !== null && $file !== $s->file) {
            foreach ($in->vars as $k => $v) {
                $in->vars[$k] = $v->map(fn($t) => $this->hopped($t->step($at, "into $file")));
            }
        }
        $in->self = $s->self;
        $in->cls = $s->cls;
        $in->page = $s->page;
        $in->top = $s->top;
        $this->stack[] = crc32($file);
        try {
            $this->block($this->pages->code($file), $in);
        } finally {
            array_pop($this->stack);
        }
        $s->page = $in->page;
        foreach ($in->vars as $k => $v) {
            $s->vars[$k] ??= $v;
        }
        return $in->ret ?? new Value();
    }

    // ---------- calls ----------

    /** @return array<int|string, Value> */
    private function args(Expr\CallLike $n, Scope $s): array
    {
        $out = [];
        if ($n->isFirstClassCallable()) {
            return $out;
        }
        foreach ($n->getArgs() as $a) {
            $v = $this->ev($a->value, $s);
            if ($a->unpack) {
                foreach ($v->f ?? [] as $k => $x) {
                    is_int($k) || ctype_digit((string) $k) ? $out[] = $x : $out[$k] = $x;
                }
                if (!$v->f) {
                    $out[] = $v->element();
                }
            } elseif ($a->name) {
                $out[$a->name->toString()] = $v;
            } else {
                $out[] = $v;
            }
        }
        return $out;
    }

    /** A call to code the repo doesn't hold: its closures run, its values are counted. */
    private function unread(string $name, array $args, ?Value $on, array $at, bool $quiet = false): Value
    {
        $out = null;
        foreach ($args as $a) {
            foreach ($a->fns as $fn) {
                $first = new Value();
                if ($on !== null) {
                    $first = $on->ext !== '' || $on->cls !== null || $on->req ? $on : $on->element();
                }
                $given = preg_match('/^(?:when|unless)$/i', $name) ? [$first, $args[0]] : [$first];
                $out = Value::join($out, $this->invoke($fn, $given, $fn->self, $at));
            }
        }
        if (!$quiet) {
            foreach ($args as $a) {
                if ($a->deep()) {
                    $this->gap('library', $at, "$name()");
                    break;
                }
            }
        }
        $v = new Value();
        if ($on !== null && $on->ext !== '') {
            $v->ext = $on->ext;
        }
        return $v;
    }

    private function funcCall(Expr\FuncCall $n, Scope $s): Value
    {
        if ($n->isFirstClassCallable()) {
            return $this->reference($n, $s);
        }
        $at = $this->at($n, $s);
        if (!$n->name instanceof Node\Name) {
            $f = $this->ev($n->name, $s);
            $args = $this->args($n, $s);
            $out = null;
            foreach ($f->fns as $fn) {
                $out = Value::join($out, $this->invoke($fn, $args, $fn->self, $at));
            }
            if ($f->cls !== null && $found = $this->index->method($f->cls, '__invoke')) {
                return $this->invoke(new Func($found[0], $found[1]->file, $found[1]->name, $found[0]->name->toString()), $args, $f, $at);
            }
            return $out ?? $this->unread('a call by value', $args, null, $at);
        }
        $full = strtolower($n->name->toString());
        if (Index::kind($s->file) !== 'php' && null !== $made = $this->pages->helper($n->name->toString(), $this->args($n, $s), $s, $at)) {
            return $made;
        }
        $spaced = $n->name->getAttribute('namespacedName');
        $mine = $this->index->functions[$spaced ? strtolower($spaced->toString()) : $full] ?? $this->index->functions[$full] ?? null;
        $args = $this->args($n, $s);
        $name = strtolower($n->name->getLast());
        if ($mine !== null) {
            return $this->invoke(new Func($mine[0], $mine[1], null, $mine[0]->name->toString()), $args, null, $at);
        }
        return $this->builtin($name, $args, $n, $s, $at);
    }

    private function builtin(string $name, array $args, Expr\FuncCall $n, Scope $s, array $at): Value
    {
        $a = $args[0] ?? new Value();
        if ($name === 'htmlspecialchars' || $name === 'htmlentities') {
            $flags = isset($n->getArgs()[1]) ? $this->textOf($n->getArgs()[1], $s) : '';
            $how = str_contains($flags, 'ENT_NOQUOTES') ? 'n' : (str_contains($flags, 'ENT_COMPAT') ? 'd' : 'q');
            return $this->escape($a, $how, $at);
        }
        if ($name === 'e') { // Laravel
            return $this->escape($a, 'q', $at);
        }
        if ($name === 'urlencode' || $name === 'rawurlencode' || $name === 'http_build_query') {
            return $this->escape(Value::tainted($a->deep()), 'u', $at);
        }
        if (preg_match(Names::ESCAPER, $name)) {
            return $this->escape($a, 'q', $at);
        }
        if (isset(Names::SQL_FUNCTION[$name])) {
            $i = Names::SQL_FUNCTION[$name];
            $this->sinkSql($args[$i < 0 ? count($args) - 1 : $i] ?? new Value(), $at, $name, true);
            return new Value();
        }
        if (preg_match(Names::SQL_QUOTE, $name)) {
            return $this->quoted($args[count($args) - 1] ?? $a);
        }
        if (Names::in('NUMBER', $name)) {
            return Value::number();
        }
        if (isset(Names::DECODE[$name])) {
            $v = clone $a->map(function ($t) {
                $t = clone $t;
                $t->esc = '';
                return $t;
            });
            $v->esc = '';
            return $v;
        }
        switch ($name) {
            case 'request':
                $v = new Value();
                $v->req = true;
                return $args ? $this->source($at, $this->textOf($n, $s)) : $v;
            case 'old':
                return new Value(); // the last form's values, printed again by the same user's session
            case 'view':
                return $this->pages->render($args, $at, $s) ?? $this->unread($name, $args, null, $at);
            case 'response':
                $v = new Value();
                $v->ext = 'response';
                $this->answer($a, $at);
                return $v;
            case 'printf':
            case 'vprintf':
                $this->output($this->format($args, $at, $s, $name === 'vprintf'), $at, $s, 'printed', $n);
                return Value::number();
            case 'sprintf':
            case 'vsprintf':
                return $this->format($args, $at, $s, $name === 'vsprintf');
            case 'implode':
            case 'join':
                $list = isset($args[1]) ? $args[1] : $a;
                $glue = isset($args[1]) ? $a : Value::known('');
                if ($list->f === null && $list->el === null && !$list->t) {
                    [$list, $glue] = [$glue, $list];
                }
                return $this->implode($glue, $list, $at, $s);
            case 'array_map':
                $fns = $a->fns;
                $out = null;
                $list = $args[1] ?? new Value();
                foreach ($fns as $fn) {
                    $out = Value::join($out, $this->invoke($fn, array_map(fn($x) => $x->element(), array_values(array_slice($args, 1))), $fn->self, $at));
                }
                if (!$fns && isset($a->f['0'], $a->f['1'])) { // array_map([$db, 'quote'], $list), $db->quote(...)
                    $out = $this->byCallable($a, [$list->element()], $at);
                }
                if (!$fns && $a->str !== null) { // array_map('intval', $list)
                    $mine = $this->index->functions[strtolower($a->str)] ?? null;
                    $call = new Expr\FuncCall(new Node\Name($a->str), [], $n->getAttributes());
                    $out = $mine ? $this->invoke(new Func($mine[0], $mine[1], null, $a->str), [$list->element()], null, $at)
                        : $this->builtin(strtolower($a->str), [$list->element()], $call, $s, $at);
                }
                $v = new Value();
                $v->el = $out ?? $list->element();
                return $v;
            case 'array_filter':
                foreach ($args[1]->fns ?? [] as $fn) {
                    $this->invoke($fn, [$a->element()], $fn->self, $at);
                }
                return $a;
            case 'array_reduce':
                $out = $args[2] ?? new Value();
                foreach ($args[1]->fns ?? [] as $fn) {
                    $out = Value::join($out, $this->invoke($fn, [$out, $a->element()], $fn->self, $at));
                }
                return $out;
            case 'array_walk':
                foreach ($args[1]->fns ?? [] as $fn) {
                    $this->invoke($fn, [$a->element()], $fn->self, $at);
                }
                return Value::number();
            case 'array_keys':
            case 'array_flip':
            case 'key':
            case 'array_key_first':
            case 'array_key_last':
                $v = new Value();
                $v->el = $this->names($a);
                foreach ($name === 'array_flip' ? [] : array_keys($a->f ?? []) as $k) {
                    $v->el = Value::join($v->el, Value::known((string) $k));
                }
                return str_contains($name, '_key_') || $name === 'key' ? $v->el : $v;
            case 'compact':
                $v = new Value();
                $v->f = [];
                foreach ($args as $x) {
                    foreach ([$x, ...array_values($x->f ?? [])] as $one) {
                        if ($one->str !== null && isset($s->vars[$one->str])) {
                            $v->f[$one->str] = $s->vars[$one->str];
                        }
                    }
                }
                return $v;
            case 'extract':
                foreach ($a->f ?? [] as $k => $x) {
                    $s->vars[$k] = $x;
                }
                if ($a->t || $a->el?->deep()) {
                    $this->gap('dynamic-include', $at, 'names made by extract()');
                }
                return Value::number();
            case 'func_get_args':
                $v = new Value();
                foreach ($s->vars as $x) {
                    $v->el = Value::join($v->el, $x);
                }
                return $v;
            case 'call_user_func':
            case 'call_user_func_array':
                return $this->byCallable($a, $name === 'call_user_func' ? array_slice($args, 1) : array_values(($args[1] ?? new Value())->f ?? [($args[1] ?? new Value())->element()]), $at);
            case 'filter_input':
            case 'filter_var':
            case 'filter_var_array':
            case 'filter_input_array':
                $said = implode(' ', array_map(fn($x) => $this->textOf($x->value, $s), array_slice($n->getArgs(), 1)));
                if (preg_match('/FILTER_(?:VALIDATE|SANITIZE_NUMBER)_(?:INT|FLOAT|BOOL\w*|IP|EMAIL)/', $said)) {
                    return Value::number();
                }
                $v = str_starts_with($name, 'filter_input') ? $this->source($at, $this->textOf($n, $s)) : $a;
                return preg_match('/FULL_SPECIAL_CHARS|SANITIZE_SPECIAL_CHARS/', $said) ? $this->escape($v, 'q', $at) : $v;
            case 'file_get_contents':
                return $a->str === 'php://input' ? $this->source($at, 'the request body') : $this->unread($name, $args, null, $at, true);
            case 'strip_tags':
                if ($this->strict) {
                    return $a;
                }
                $a->deep() && $this->gap('quoted', $at, 'strip_tags()');
                return new Value();
            case 'json_encode':
                $a->deep() && !$this->strict && $this->gap('encoded', $at, 'json_encode()');
                return $this->strict ? $a->map(fn($t) => $t) : new Value();
            case 'header':
                if (preg_match('~^content-type:\s*(?!text/html|application/xhtml)~i', $a->skeleton())) {
                    $this->plain = true;
                }
                return new Value();
            case 'define':
                return new Value();
            case 'app':
            case 'resolve':
                return $a->str !== null && $this->index->class($a->str) ? $this->instance($a->str) : new Value();
            case 'str_repeat':
            case 'array_fill':
                $v = $name === 'str_repeat' ? $a : ($args[2] ?? new Value());
                $out = new Value();
                $out->text = $v->str;
                $out->t = $v->t;
                return $name === 'str_repeat' ? $out : Value::join($out, (function () use ($v) {
                    $l = new Value();
                    $l->el = $v;
                    return $l;
                })());
            case 'explode':
                $v = new Value();
                $v->el = $args[1] ?? new Value();
                return $v;
            case 'str':
                return $a;
            case 'range':
                $v = new Value();
                $v->el = Value::number();
                return $v;
        }
        if (isset(Names::PICK[$name])) {
            $out = $a->element();
            foreach (array_slice($args, 1) as $x) {
                $out = Value::join($out, $x);
            }
            return $a->num ? $a : $out;
        }
        if (Names::in('KEEP', $name)) {
            if ($name === 'preg_replace' && $args && preg_match('~^(.)\[\^[\w\s\\\\-]*\]\+?\1[a-z]*$~i', $a->skeleton()) && !preg_match('/["\'<>]/', $a->skeleton())) {
                ($args[2] ?? $a)->deep() && $this->gap('checked', $at, 'preg_replace() keeps letters and digits only');
                return new Value();
            }
            $out = null;
            foreach ($args as $x) {
                $out = Value::join($out, $x);
            }
            $out = clone ($out ?? new Value());
            if (in_array($name, ['str_replace', 'strtr'], true) && in_array(($args[1] ?? $a)->str, ["''", '``', '""', "\\'"], true)) {
                $out = clone $this->quoted($out);
            }
            $out->str = $out->text = null;
            $out->num = $a->num && count($args) < 2;
            if ($name === 'nl2br') { // adds <br> only
                $out->esc = $a->esc;
            }
            return $out;
        }
        if (Names::in('SAFE', $name)) {
            foreach ($args as $x) {
                foreach ($x->fns as $fn) {
                    $this->invoke($fn, [], $fn->self, $at);
                }
            }
            return new Value();
        }
        return $this->unread($name, $args, null, $at, Names::in('QUIET', $name));
    }

    private function quoted(Value $v): Value
    {
        if ($v->num) {
            return $v;
        }
        return $v->map(function ($t) {
            $t = clone $t;
            $t->quoted = true;
            return $t;
        });
    }

    /** `trim(...)`, `$db->quote(...)`, `Util::backquote(...)`: the function itself, not a call. */
    private function reference(Expr\CallLike $n, Scope $s): Value
    {
        if ($n instanceof Expr\FuncCall) {
            return $n->name instanceof Node\Name ? Value::known($n->name->toString()) : $this->ev($n->name, $s);
        }
        $v = new Value();
        if (($n instanceof Expr\MethodCall || $n instanceof Expr\StaticCall) && $n->name instanceof Node\Identifier) {
            $on = $n instanceof Expr\MethodCall ? $this->ev($n->var, $s) : Value::known((string) $this->className($n->class, $s));
            $v->f = ['0' => $on, '1' => Value::known($n->name->toString())];
        }
        return $v;
    }

    private function byCallable(Value $f, array $args, array $at): Value
    {
        $out = null;
        foreach ($f->fns as $fn) {
            $out = Value::join($out, $this->invoke($fn, $args, $fn->self, $at));
        }
        if ($out === null && isset($f->f['0'], $f->f['1']) && $f->f['1']->str !== null) {
            $class = $f->f['0']->cls ?? $f->f['0']->str;
            if ($class !== null && $found = $this->index->method($class, $f->f['1']->str)) {
                return $this->invoke(new Func($found[0], $found[1]->file, $found[1]->name, $f->f['1']->str), $args, $f->f['0'], $at);
            }
            if ($out === null && preg_match(Names::SQL_QUOTE, $f->f['1']->str)) {
                return $this->quoted(reset($args) ?: new Value());
            }
        }
        return $out ?? $this->unread('a call by value', $args, null, $at);
    }

    /** sprintf(): the pieces between and in its placeholders. */
    private function format(array $args, array $at, Scope $s, bool $list): Value
    {
        $a = array_values($args);
        $format = $a[0] ?? new Value();
        $rest = $list ? array_values(($a[1] ?? new Value())->f ?? [($a[1] ?? new Value())->element()]) : array_slice($a, 1);
        if ($format->t || $format->str === null) {
            return $this->build([$format, ...array_merge(...array_map(fn($r) => [Value::known(' '), $r], $rest))], $at, $s);
        }
        $pieces = [];
        $next = 0;
        foreach (preg_split('/(%(?:\d+\$)?[-+0 ]*(?:\'.)?\d*(?:\.\d+)?[a-zA-Z%])/', $format->str, -1, PREG_SPLIT_DELIM_CAPTURE) as $i => $part) {
            if ($i % 2 === 0) {
                $pieces[] = Value::known($part);
            } elseif ($part === '%%') {
                $pieces[] = Value::known('%');
            } else {
                $which = preg_match('/^%(\d+)\$/', $part, $m) ? (int) $m[1] - 1 : $next++;
                $x = $list && !isset($rest[$which]) ? end($rest) ?: new Value() : $rest[$which] ?? new Value();
                $pieces[] = preg_match('/[dufFeEgGxXobc]$/', $part) ? Value::number() : $x;
            }
        }
        return $this->build($pieces, $at, $s);
    }

    private function implode(Value $glue, Value $list, array $at, Scope $s): Value
    {
        $pieces = [];
        foreach ($list->f ?? [] as $x) {
            if ($pieces) {
                $pieces[] = $glue;
            }
            $pieces[] = $x;
        }
        $rest = Value::join($list->el, $list->t ? Value::tainted($list->t) : null);
        if ($rest !== null) {
            $pieces = [...$pieces, $glue, $rest, $glue];
        }
        return $this->build($pieces ?: [new Value()], $at, $s);
    }

    /** Text handed to a response object: HTML, unless the code says otherwise. */
    private function answer(Value $v, array $at): void
    {
        $html = array_filter($v->t, fn($t) => $t->html !== null);
        if ($html) {
            $this->sinkHtml(Value::tainted($html), $at, '', 'sent as the page');
        }
    }

    private function news(Expr\New_ $n, Scope $s): Value
    {
        $at = $this->at($n, $s);
        $args = $this->args($n, $s);
        if ($n->class instanceof Stmt\Class_) {
            return new Value();
        }
        $class = $this->className($n->class, $s);
        $info = $this->index->class($class);
        if ($info === null) {
            $v = $class === null ? new Value() : $this->instance($class);
            $short = $class === null ? '' : substr(strrchr("\\$class", '\\'), 1);
            if (preg_match('/^(?:Html)?Response$/', $short) && $args) {
                $this->answer(reset($args), $at);
            } elseif ($short === 'Expression' && $args && preg_match('/^\\\\?(?:Illuminate|Doctrine|Laminas|Zend|Cake|yii)\\\\/', (string) $class)) {
                $this->sinkSql(reset($args), $at, 'new Expression', true);
            } elseif ($short === 'HtmlString' && $args) {
                $html = clone reset($args);
                $html->ext = 'html'; // a page prints it as it is
                return $html;
            } else {
                $this->unread("new $short", $args, null, $at, (bool) preg_match('/Exception$|^Json|Error$/', $short));
            }
            if (preg_match('/^Array(?:Object|Iterator|Collection)$|^Collection$/', $short) && $args) {
                return reset($args);
            }
            return $v;
        }
        $found = $this->index->method($info->name, '__construct');
        if ($found === null) {
            foreach ($args as $a) {
                if ($a->deep()) {
                    $this->gap('library', $at, "new {$info->name}");
                    break;
                }
            }
            return $this->instance($info->name);
        }
        $v = Value::of($info->name);
        $this->invoke(new Func($found[0], $found[1]->file, $found[1]->name, '__construct'), $args, $v, $at);
        if ($v->f === null && !array_filter($args, fn($a) => $a->deep())) {
            return $this->instance($info->name); // built before with the same arguments
        }
        $v->req = $this->index->isA($info->name, Names::REQUEST_CLASS) && $this->outside($info->name, Names::REQUEST_CLASS);
        return $v;
    }

    private function staticCall(Expr\StaticCall $n, Scope $s): Value
    {
        if ($n->isFirstClassCallable()) {
            return $this->reference($n, $s);
        }
        $at = $this->at($n, $s);
        $class = $this->className($n->class, $s);
        $args = $this->args($n, $s);
        if (!$n->name instanceof Node\Identifier) {
            return $this->unread('a call by value', $args, null, $at);
        }
        $name = $n->name->toString();
        $low = strtolower($name);
        $short = $class === null ? '' : substr(strrchr("\\$class", '\\'), 1);
        $found = $this->index->method($class, $name) ?? $this->index->method($class, "scope$name");
        if ($found !== null && $found[0]->stmts !== null) {
            $static = $found[0]->isStatic();
            $own = $n->class instanceof Node\Name && in_array($n->class->toLowerString(), ['parent', 'self', 'static'], true) && $s->self !== null;
            $self = $own ? $s->self : ($static ? Value::of((string) $class) : $this->instance((string) $class));
            if (str_starts_with(strtolower($found[0]->name->toString()), 'scope') && !str_starts_with($low, 'scope')) {
                $query = new Value();
                $query->ext = 'query';
                $args = [$query, ...$args];
            }
            return $this->invoke(new Func($found[0], $found[1]->file, $found[1]->name, $name), $args, $self, $at);
        }
        $a = $args[0] ?? new Value();
        if (in_array($short, ['Request', 'Input'], true) && $this->index->class($class) === null) {
            $on = new Value();
            $on->req = true;
            return $this->requestCall($on, $name, $args, $n, $s);
        }
        if ($short === 'View' && $low === 'make') {
            return $this->pages->render($args, $at, $s) ?? $this->unread($name, $args, null, $at);
        }
        if (preg_match(Names::SQL_RAW, $name) || ($low === 'raw' && $short === 'DB')) {
            $this->sinkSql($a, $at, $name, true);
            $v = $this->unread($name, array_slice($args, 1), null, $at, true);
            $v->ext = 'query';
            return $v;
        }
        if ($this->sqlCall($name, $args, null, $at, $short === 'DB')) {
            return new Value();
        }
        if (in_array($short, ['Str', 'Stringable', 'Arr'], true)) {
            if (in_array($low, ['slug', 'uuid', 'random', 'camel', 'studly', 'ulid', 'is', 'contains', 'startswith', 'length', 'plural'], true)) {
                return new Value();
            }
            $out = null;
            foreach ($args as $x) {
                $out = Value::join($out, $x);
            }
            $out = clone ($out ?? new Value());
            $out->str = $out->text = null;
            return $out;
        }
        if ($short === 'Js' || ($short === 'Blade' && $low === 'e')) {
            return new Value();
        }
        if (preg_match(Names::ESCAPER, $name)) {
            return $this->escape($a, 'q', $at);
        }
        if (preg_match(Names::SQL_QUOTE, $name)) {
            return $this->quoted($args[count($args) - 1] ?? $a);
        }
        $v = $this->unread($name, $args, null, $at, in_array($short, ['Log', 'Cache', 'Session', 'Redirect', 'Storage', 'Cookie', 'Event', 'Mail', 'Carbon', 'Assert', 'Gate', 'Hash', 'Auth', 'Validator'], true));
        if ($found === null && $this->index->class($class) !== null) { // Laravel: User::where(...)
            $v->ext = 'query';
        } elseif ($short === 'DB') {
            $v->ext = 'query';
        } elseif (preg_match('/^(?:getInstance|instance|get|create|make|new)$/i', $name) && $class !== null) {
            $v->ext = $class;
        }
        return $v;
    }

    /** A call that takes a whole SQL statement. True: it was one, and a request value is in it. */
    private function sqlCall(string $name, array $args, ?Value $on, array $at, bool $sure): bool
    {
        if (!preg_match(Names::SQL_CALL, $name) || !$args || ($on !== null && $on->req)) {
            return false;
        }
        $a = $args[0] ?? $args['sql'] ?? $args['query'] ?? reset($args);
        if (!$a->t && !($a->el?->t)) {
            return false;
        }
        $sure = $sure || ($on !== null && preg_match('/PDO|mysqli|Connection$|EntityManager/i', $on->ext));
        return $this->sinkSql($a, $at, $name, $sure);
    }

    private function methodCall(Expr\MethodCall|Expr\NullsafeMethodCall $n, Scope $s): Value
    {
        if ($n->isFirstClassCallable()) {
            return $this->reference($n, $s);
        }
        $at = $this->at($n, $s);
        $on = $this->ev($n->var, $s);
        $args = $this->args($n, $s);
        if (!$n->name instanceof Node\Identifier) {
            return $this->unread('a call by value', $args, null, $at);
        }
        $name = $n->name->toString();
        $low = strtolower($name);
        if ($n->var instanceof Expr\Variable && $n->var->name === 'this' && in_array($low, ['validate'], true) && isset($args[0]) && $args[0]->req) {
            return $this->validated($args[0], $n->getArgs()[1]->value ?? null, $n, $s);
        }
        if ($on->fns && in_array($low, ['call', '__invoke', 'bindto'], true)) {
            return $this->byCallable($on, $args, $at);
        }
        if ($on->cls !== null && !$this->strict && preg_match('/^(?:text|parse|convert|converttohtml|purify|render|transform|line)$/', $low)
            && $this->index->isA($on->cls, '/Parsedown|Markdown|CommonMark|Purifier|Sanitizer/')) {
            return $this->unread($name, $args, null, $at);
        }
        if ($on->cls !== null) {
            $found = $this->index->method($on->cls, $name);
            $targets = $found !== null && $found[0]->stmts !== null ? [[$found, $on]] : [];
            if (!$targets) {
                foreach ($this->index->below($on->cls) as $one) {
                    $under = $this->index->method($one, $name);
                    if ($under !== null && $under[0]->stmts !== null) {
                        $targets[spl_object_id($under[0])] = [$under, $this->instance($one)];
                    }
                }
                if (count($targets) > 4) {
                    array_filter($args, fn($a) => $a->deep()) && $this->gap('unknown-call', $at, "$name() has many versions");
                    $targets = [];
                }
            }
            if ($targets) {
                $before = count($this->findings);
                $out = null;
                foreach ($targets as [[$node, $info], $self]) {
                    $out = Value::join($out, $this->invoke(new Func($node, $info->file, $info->name, $name), $args, $self, $at));
                }
                if ($before === count($this->findings)) { // a database class of the repo's own on a library
                    $this->sqlCall($name, $args, null, $at, false);
                }
                return $this->pages->byName($name, $args, $at, $s, $on, true) ?? $out ?? new Value();
            }
        }
        if ($on->req) {
            return $this->requestCall($on, $name, $args, $n, $s);
        }
        if (null !== $page = $this->pages->byName($name, $args, $at, $s, $on, false)) {
            return $page;
        }
        $a = $args[0] ?? new Value();
        if (preg_match(Names::SQL_RAW, $name) || ($low === 'raw' && $on->ext === 'query')) {
            $this->sinkSql($a, $at, $name, true);
            $v = $this->unread($name, array_slice($args, 1), $on, $at, true);
            $v->ext = $on->ext ?: 'query';
            return $v;
        }
        if ($on->ext === 'doctrine' && preg_match(Names::SQL_PART, $name)) {
            foreach ($args as $x) {
                $this->sinkSql($x, $at, $name, true);
            }
            return $on;
        }
        if (preg_match('/^(?:andwhere|orwhere|andhaving)$/', $low) || ($low === 'where' && count($args) === 1)) {
            $built = array_filter($a->t, fn($t) => $t->sql !== null);
            if ($built) {
                $this->sinkSql(Value::tainted($built), $at, $name, true);
                return $on;
            }
        }
        if ($this->sqlCall($name, $args, $on, $at, false)) {
            return new Value();
        }
        if ($low === 'createquerybuilder') {
            $v = new Value();
            $v->ext = 'doctrine';
            return $v;
        }
        if (preg_match(Names::SQL_QUOTE, $name)) {
            return $this->quoted($a);
        }
        if (preg_match(Names::ESCAPER, $name)) {
            return $this->escape($a, 'q', $at);
        }
        if (preg_match('/^(?:write|setcontent|html|setbody)$/', $low) && $args) {
            $low === 'html' && preg_match('/response/i', $on->ext) ? $this->sinkHtml($a, $at, '', 'sent as the page') : $this->answer($a, $at);
            return $on;
        }
        if ($low === 'getdata' && preg_match('/Form/', $on->ext)) { // a Symfony form's own values
            return $this->source($at, $this->textOf($n, $s));
        }
        if ($low === 'createform') {
            $v = new Value();
            $v->ext = 'Form';
            return $v;
        }
        if ($on->t || $on->el !== null || $on->f !== null && $on->cls === null) { // text or a list wrapped in an object
            if (preg_match('/^(?:map|transform|flatmap|each|filter|reject|reduce|sortby|tap|pipe)$/', $low)) {
                $out = null;
                foreach ($a->fns as $fn) {
                    $out = Value::join($out, $this->invoke($fn, [$on->element()], $fn->self, $at));
                }
                if (in_array($low, ['map', 'transform', 'flatmap'], true) && $out !== null) {
                    $v = new Value();
                    $v->el = $out;
                    return $v;
                }
                return $on;
            }
            if (in_array($low, ['count', 'length', 'isempty', 'isnotempty', 'contains', 'startswith', 'toint', 'tointeger', 'tofloat', 'toboolean', 'slug', 'exactly', 'is'], true)) {
                return Value::number();
            }
            if (in_array($low, ['implode', 'join'], true)) {
                return $this->implode($args[1] ?? $a, $on, $at, $s);
            }
            if ($low === 'get' || $low === 'pull') {
                return $this->index_($on, $a->str);
            }
            return clone $on;
        }
        $quiet = (bool) preg_match('/^(?:log|debug|info|warning|error|notice|critical|addflash|flash|persist|remove|redirect\w*|json|setparameter|setparameters|bindvalue|bindparam|bind_param|dispatch|assert\w*|with|withinput|witherrors|has|is\w*|can|authorize|header|setheader|setcookie|cookie|execute|fresh|save|fill)$/', $low);
        // Laravel's where('column', 'like', $value): the value is sent beside the SQL. Only on its query builder, and
        // only if the column and the operator are the code's own words
        $quiet = $quiet || ($on->ext === 'query' && preg_match(Names::SQL_BOUND, $name) && count($args) >= 2 && count($args) <= 3
            && isset($args[0], $args[1]) && $args[0]->str !== null && !$args[0]->deep()
            && (count($args) === 2 || ($args[1]->str !== null && !$args[1]->deep())));
        return $this->unread($name, $args, $on, $at, $quiet);
    }

    private function validated(Value $req, ?Node $rules, Node $n, Scope $s): Value
    {
        $v = $this->source($this->at($n, $s), $this->textOf($n, $s));
        if ($rules instanceof Expr\Array_) {
            $v->limited = $this->limits($rules);
        }
        return $v;
    }

    public function requestCall(Value $on, string $name, array $args, Node $n, Scope $s): Value
    {
        $low = strtolower($name);
        $at = $this->at($n, $s);
        $field = isset($args[0]) ? $args[0]->str : null;
        if ($on->bag === 'attributes' || $on->bag === 'server') {
            return $on->bag === 'server' && $field !== null && preg_match(Names::SERVER, $field) ? $this->source($at, $this->textOf($n, $s)) : new Value();
        }
        if ($on->bag === '' && in_array($low, Names::REQUEST_BAG, true) && !$args && $low !== 'query') {
            $v = new Value();
            $v->req = true;
            $v->bag = $low;
            return $v;
        }
        if (preg_match(Names::REQUEST_NUMBER, $name)) {
            return Value::number();
        }
        if (in_array($low, ['validate', 'validatewithbag'], true)) {
            return $this->validated($on, $n->getArgs()[$low === 'validate' ? 0 : 1]->value ?? null, $n, $s);
        }
        if (preg_match(Names::REQUEST_TEXT, $name)) {
            $v = $this->source($at, $this->textOf($n, $s));
            $v->limited = $on->limited;
            $v = $this->limited($v, $on, $field);
            return isset($args[1]) && $low !== 'date' ? Value::join($v, $args[1]) : $v;
        }
        return $this->unread($name, $args, null, $at, true);
    }
}
