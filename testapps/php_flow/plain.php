<?php
$id = $_GET['id'];
$pdo = new PDO('x');
$pdo->query("SELECT * FROM t WHERE id = $id");          // 4 yes
$n = (int) $_GET['n'];
$pdo->query("SELECT * FROM t WHERE id = $n");           // no
function find($db, $w) { $sql = "SELECT * FROM t WHERE " . $w; return $db->query($sql); } // 7 yes
find($pdo, $_POST['w']);
$o = in_array($_GET['o'], ['a','b'], true) ? $_GET['o'] : 'a';
$pdo->query("SELECT * FROM t ORDER BY $o");             // no (checked)
echo $_GET['q'];                                        // 11 yes
echo htmlspecialchars($_GET['q']);                      // no
echo '<a href=' . htmlspecialchars($_GET['q']) . '>';   // 13 yes
echo '<a title="' . htmlspecialchars($_GET['q']) . '">'; // no
echo '<a href=' . htmlspecialchars($zzz) . '>';   // 15 place
$x = json_decode(file_get_contents('php://input'), true);
$pdo->exec("DELETE FROM t WHERE a = '" . $x['a'] . "'"); // 17 yes
printf('<b>%s</b>', $_COOKIE['c']); // 18
printf('<b>%d</b>', $_COOKIE['c']); // no
$st = $pdo->prepare("SELECT * FROM t WHERE a = ?"); $st->execute([$_GET['a']]); // no
$cache->get("user:" . $_GET['a']); // no
extract(['title' => $_GET['t']]); include 'tpl/page.php';
