<?php

namespace Tests;

class NotesTest extends PageCase
{
    public function testItFindsNotesByText(): void
    {
        self::assertStringContainsString('buy milk', $this->page('/notes', ['q' => 'milk']));
        self::assertStringNotContainsString('buy milk', $this->page('/notes', ['q' => 'bread']));
    }

    public function testItGreets(): void
    {
        self::assertStringContainsString('Hello Ann', $this->page('/hello', ['name' => 'Ann']));
    }

    public function testHiddenNotesStayHidden(): void
    {
        $page = $this->page('/notes');
        self::assertStringContainsString('buy milk', $page);
        self::assertStringNotContainsString('the secret', $page);
    }
}
