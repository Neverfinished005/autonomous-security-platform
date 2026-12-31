<?php
// Never run: a file that ended the reading, or answered it, would show here.
if (PHP_SAPI === 'none') { exit(3); }
class Db { function __construct(private PDO $p) {}
 function name(string $n, bool $q = false): string { if ($q) { return $this->backquote($n); } return $n; }
 function backquote(string $n): string { return '`' . str_replace('`', '``', $n) . '`'; }
 function quoteString(string $s): string { return $this->p->quote($s); }
 function run(string $a) { $this->p->query("SELECT * FROM " . $this->name($a, true) . " WHERE 1"); }  // 6 weak
 function bad(string $a) { $this->p->query("SELECT * FROM " . $this->name($a, false) . " WHERE 1"); } // 7 likely
 function many(array $l) { $l = array_map($this->quoteString(...), $l); $this->p->query("SELECT 1 FROM t WHERE a IN (" . implode(',', $l) . ")"); } // 8 weak
 function pair(array $l) { $l = array_map([$this, 'quoteString'], $l); $this->p->query("SELECT 1 FROM t WHERE a IN (" . implode(',', $l) . ")"); } // 9 weak
}
$d = new Db(new PDO('x')); $d->run($_GET['a']); $d->bad($_GET['a']); $d->many($_GET['l']); $d->pair($_GET['l']);
$p = new PDO('x');
$x = $_GET['x'];
if ($x !== 'START' && $x !== 'STOP') { return; }
$p->query("$x SLAVE; SELECT 1");                       // 15 weak
$m = $_GET['m'];
if ($m !== '') { $m = htmlspecialchars($m); }
echo '<p>' . $m;                                       // 18 not likely
$n = $_GET['n'];
if (preg_match('/[^a-zA-Z0-9_]+/', $n) !== 1) { $p->query("SET GLOBAL $n = 1"); } // 20 weak
if (preg_match('/[^a-zA-Z0-9_]+/', $n)) { $p->query("SET GLOBAL $n = 2"); }       // 21 likely
if (preg_match('/[^"a-z]/', $n) !== 1) { $p->query("SET GLOBAL $n = 3"); }        // 22 likely
if (in_array($_POST['f'][$x], ['A', 'B'], true)) { $p->query("SELECT " . $_POST['f'][$x] . "(1)"); } // 23 weak
$i = 1;
if (in_array($_POST['f'][$i], ['A'], true)) { $i = 2; $p->query("SELECT " . $_POST['f'][$i] . "(1)"); } // 25 likely
echo implode(', ', array_map(htmlspecialchars(...), $_GET['l'])), implode(array_map('htmlspecialchars', $_GET['l'])); // 26 nothing
$q = true; if (!$q) { echo $_GET['z']; } // 27 nothing
while ($r = next($rows)) { if ($q) { echo $_GET['z2']; $q = false; } else { echo $_GET['z3']; } } // 28 likely
$l = $_POST['l']; foreach ($l as $k => $v) { $l[$k] = (int) $v; } $p->query("SELECT 1 FROM t WHERE a IN (" . implode(',', $l) . ")"); // 29 nothing
$l = $_POST['l']; foreach ($l as $k => $v) { if ($v) { continue; } $l[$k] = (int) $v; } $p->query("SELECT 2 FROM t WHERE a IN (" . implode(',', $l) . ")"); // 30 likely
$l = $_POST['l']; foreach ($l as $k => $v) { if ($k) { $l[$k] = (int) $v; } } $p->query("SELECT 3 FROM t WHERE a IN (" . implode(',', $l) . ")"); // 31 likely
function p(DateTime|string $x) { if ($x instanceof DateTime) { echo $x; } else { echo htmlspecialchars($x); } echo $x; } p($_GET['p']); // 32 likely
