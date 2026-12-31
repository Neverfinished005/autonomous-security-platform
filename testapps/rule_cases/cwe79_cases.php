<?php
// Cases for rules/php/cwe79.yml: code, then a page.
final class Lists
{
    public function items(array $names): string
    {
        $good = array_map(fn(string $n): string => '<li>' . htmlspecialchars($n) . '</li>', $names);
        // ok: autosp.cwe79.php-unescaped-output
        return '<ul>' . implode('', $good) . '</ul>';
    }

    public function halfItems(array $names): string
    {
        $bad = array_map(fn(string $n): string => '<li id="' . $n . '">' . htmlspecialchars($n) . '</li>', $names);
        // ruleid: autosp.cwe79.php-unescaped-output
        return '<ul>' . implode('', $bad) . '</ul>';
    }

    public function otherItems(array $names, string $tag): string
    {
        $bad = array_map(fn(string $n): string => '<li>' . htmlspecialchars($tag) . $n . '</li>', $names);
        // ruleid: autosp.cwe79.php-unescaped-output
        return '<ul>' . implode('', $bad) . '</ul>';
    }

    public function rawAfter(array $names, string $end): string
    {
        $good = array_map(fn($n) => '<li>' . htmlspecialchars($n) . '</li>', $names);
        // ruleid: autosp.cwe79.php-unescaped-output
        return '<ul>' . implode('', $good) . $end . '</ul>';
    }
}

function show(string $name, $request, $view)
{
    // ruleid: autosp.cwe79.php-unescaped-output
    echo '<b>' . $name . '</b>';
    // ruleid: autosp.cwe79.php-unescaped-output
    echo "<b>$name</b>";
    // ruleid: autosp.cwe79.php-unescaped-output
    echo $_GET['q'];
    // ruleid: autosp.cwe79.php-unescaped-output
    print($_GET['q']);
    // ok: autosp.cwe79.php-unescaped-output
    echo '<b>' . htmlspecialchars($name) . '</b>';
    // ok: autosp.cwe79.php-unescaped-output
    echo '<b>' . $view->escape($name) . '</b>';
    // ok: autosp.cwe79.php-unescaped-output
    echo '<b>' . (int) $name . '</b>';
    // ok: autosp.cwe79.php-unescaped-output
    echo $name;
    // ruleid: autosp.cwe79.php-unescaped-output
    return '<li>' . $name . '</li>';

}
?>
<!-- // ruleid: autosp.cwe79.php-page-prints-variable -->
<p><?= $title ?></p>
<!-- // ruleid: autosp.cwe79.php-page-prints-variable -->
<p><?php echo $user['name']; ?></p>
<!-- // ruleid: autosp.cwe79.php-page-prints-variable -->
<p><?= $user->name ?></p>
<!-- // ok: autosp.cwe79.php-page-prints-variable -->
<p><?= htmlspecialchars($title) ?></p>
<!-- // ok: autosp.cwe79.php-page-prints-variable -->
<p><?= $this->text->e($title) ?></p>
<!-- // ruleid: autosp.cwe79.escaped-for-the-wrong-place -->
<p class=<?= htmlspecialchars($title) ?>>x</p>
