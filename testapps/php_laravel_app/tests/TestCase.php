<?php

namespace Tests;

use App\Models\Note;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Support\Facades\Schema;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('notes', function (Blueprint $table) {
            $table->id();
            $table->string('body');
            $table->boolean('hidden')->default(false);
        });
        Note::create(['body' => 'buy milk', 'hidden' => 0]);
        Note::create(['body' => 'the secret', 'hidden' => 1]);
    }
}
