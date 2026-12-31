<?php
// Cases for rules/php/cwe89.yml. `// ruleid:` is on the line above a hit, `// ok:` above none.
use Illuminate\Support\Facades\DB;

final class Cases
{
    private const COLUMNS = ['id' => 'id', 'name' => 'name'];
    private string $table = 'users';

    public function pdo(PDO $db, string $name, array $ids, int $page)
    {
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->query("SELECT * FROM users WHERE name = '$name'");
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->query("SELECT * FROM users WHERE name = '" . $name . "'");
        $sql = 'SELECT * FROM users WHERE 1=1';
        $sql .= " AND name = '{$name}'";
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->prepare($sql);
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->exec(sprintf("DELETE FROM users WHERE name = '%s'", $name));
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->query("SELECT * FROM users WHERE name = '" . addslashes($name) . "'");
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $db->query('SELECT * FROM users WHERE id IN (' . implode(',', $ids) . ')');
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->prepare('SELECT * FROM users WHERE name = ?')->execute([$name]);
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->query('SELECT * FROM users LIMIT ' . (int) $page);
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->query("SELECT * FROM {$this->table} WHERE id = 1");
        $marks = implode(',', array_fill(0, count($ids), '?'));
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->prepare("SELECT * FROM users WHERE id IN ($marks)")->execute($ids);
    }

    public function arrow(PDO $db, array $names, array $ids)
    {
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        array_map(fn(string $n) => $db->query("SELECT * FROM users WHERE name = '$n'"), $names);
        $marks = implode(',', array_map(fn() => '?', $ids));
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->prepare("SELECT * FROM users WHERE id IN ($marks)");
    }

    public function mysqli(mysqli $link, string $name)
    {
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        mysqli_query($link, "SELECT * FROM users WHERE name = '$name'");
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $link->query("SELECT * FROM users WHERE name = '" . $_GET['name'] . "'");
        $stmt = $link->prepare('SELECT * FROM users WHERE name = ?');
        // ok: autosp.cwe89.php-sql-built-from-strings
        $stmt->bind_param('s', $name);
    }

    public function laravel($request, string $name, string $sort)
    {
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        DB::select("SELECT * FROM users WHERE name = '$name'");
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        User::whereRaw("name = '$name'")->get();
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        User::query()->orderByRaw($request->input('sort'));
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        User::select(DB::raw($sort));
        // ok: autosp.cwe89.php-sql-built-from-strings
        DB::select('SELECT * FROM users WHERE name = ?', [$name]);
        // ok: autosp.cwe89.php-sql-built-from-strings
        User::whereRaw('name = ?', [$name])->get();
        // ok: autosp.cwe89.php-sql-built-from-strings
        User::where('name', 'like', "%{$name}%")->update(['name' => "x$name"]);
        // ok: autosp.cwe89.php-sql-built-from-strings
        User::orderByRaw(self::COLUMNS[$sort] ?? 'id');
    }

    public function doctrine($em, $connection, string $name)
    {
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $em->createQuery("SELECT u FROM User u WHERE u.name = '$name'");
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $connection->executeQuery("SELECT * FROM users WHERE name = '" . $name . "'");
        $qb = $em->createQueryBuilder();
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $qb->where("u.name LIKE '" . $name . "%'");
        // ok: autosp.cwe89.php-sql-built-from-strings
        $qb->where('u.name LIKE :name')->setParameter('name', $name . '%');
        // ok: autosp.cwe89.php-sql-built-from-strings
        $qb->where(['name' => "x$name"]);
        // ok: autosp.cwe89.php-sql-built-from-strings
        $qb->where(function ($q) use ($name) { $q->where('name', "x$name"); });
        // ruleid: autosp.cwe89.php-sql-built-from-strings
        $qb->andWhere("u.name = '$name'");
        // ok: autosp.cwe89.php-sql-built-from-strings
        $qb->andWhere('u.name = :name')->setParameter('name', $name);
    }

    public function notSql($redis, $cache, string $id, PDO $db, string $sql)
    {
        // ok: autosp.cwe89.php-sql-built-from-strings
        $redis->get("user:$id");
        // ok: autosp.cwe89.php-sql-built-from-strings
        Cache::remember("user:{$id}", 60, fn() => 1);
        // ok: autosp.cwe89.php-sql-built-from-strings
        $cache->set('update:' . $id, 1);
        // ok: autosp.cwe89.php-sql-built-from-strings
        $db->query($sql);
    }
}
