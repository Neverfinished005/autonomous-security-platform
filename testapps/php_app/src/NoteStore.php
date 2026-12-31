<?php

declare(strict_types=1);

namespace Notes;

use PDO;

final class NoteStore
{
    public function __construct(private readonly PDO $db)
    {
        $db->exec('CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)');
    }

    public function add(string $owner, string $body): int
    {
        if (trim($body) === '') {
            throw new \InvalidArgumentException('a note needs a body');
        }
        $this->db->prepare('INSERT INTO notes (owner, body) VALUES (?, ?)')->execute([$owner, $body]);
        return (int) $this->db->lastInsertId();
    }

    /** @return list<string> */
    public function of(string $owner): array
    {
        $rows = $this->db->prepare('SELECT body FROM notes WHERE owner = ? ORDER BY id');
        $rows->execute([$owner]);
        return $rows->fetchAll(PDO::FETCH_COLUMN);
    }

    /** @return list<string> */
    public function search(string $owner, string $text): array
    {
        $sql = "SELECT body FROM notes WHERE owner = '" . $owner . "' AND body LIKE '%" . $text . "%'";
        return $this->db->query($sql)->fetchAll(PDO::FETCH_COLUMN);
    }
}
