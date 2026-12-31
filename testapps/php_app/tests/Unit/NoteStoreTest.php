<?php

declare(strict_types=1);

namespace Notes\Tests\Unit;

use Notes\NoteStore;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class NoteStoreTest extends TestCase
{
    private NoteStore $store;

    protected function setUp(): void
    {
        $this->store = new NoteStore(new PDO('sqlite::memory:'));
    }

    public function testKeepsNotesApartByOwner(): void
    {
        $this->store->add('ada', 'one');
        $this->store->add('bob', 'two');
        self::assertSame(['one'], $this->store->of('ada'));
    }

    public function testSearchFindsText(): void
    {
        $this->store->add('ada', 'buy milk');
        $this->store->add('ada', 'call home');
        self::assertSame(['buy milk'], $this->store->search('ada', 'milk'));
    }

    /** @return array<string, array{string}> */
    public static function empties(): array
    {
        return ['nothing' => [''], 'only spaces' => ['   ']];
    }

    #[DataProvider('empties')]
    public function testRefusesAnEmptyNote(string $body): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->store->add('ada', $body);
    }

    public function testWritesInsideTheRepoFolder(): void
    {
        $file = dirname(__DIR__, 2) . '/notes.sqlite';
        (new NoteStore(new PDO("sqlite:$file")))->add('ada', 'kept');
        self::assertFileExists($file);
    }
}
