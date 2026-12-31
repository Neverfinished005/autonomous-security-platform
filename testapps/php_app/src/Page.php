<?php

declare(strict_types=1);

namespace Notes;

final class Page
{
    /** @param list<string> $notes */
    public static function list(array $notes): string
    {
        $items = array_map(fn(string $n): string => '<li>' . htmlspecialchars($n) . '</li>', $notes);
        return '<ul>' . implode('', $items) . '</ul>';
    }
}
