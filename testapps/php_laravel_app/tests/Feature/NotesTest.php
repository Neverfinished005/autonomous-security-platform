<?php

namespace Tests\Feature;

use Tests\TestCase;

class NotesTest extends TestCase
{
    public function test_it_finds_notes_by_text(): void
    {
        $this->get('/notes?q=milk')->assertOk()->assertSee('buy milk');
        $this->get('/notes?q=bread')->assertOk()->assertDontSee('buy milk');
    }

    public function test_it_greets(): void
    {
        $this->get('/hello?name=Ann')->assertOk()->assertSee('Hello Ann');
    }

    public function test_hidden_notes_stay_hidden(): void
    {
        $this->get('/notes')->assertOk()->assertSee('buy milk')->assertDontSee('the secret');
    }
}
