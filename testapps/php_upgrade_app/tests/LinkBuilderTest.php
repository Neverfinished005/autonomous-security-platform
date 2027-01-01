<?php

declare(strict_types=1);

namespace Links\Tests;

use GuzzleHttp\Psr7\Uri;
use Links\LinkBuilder;
use PHPUnit\Framework\TestCase;

final class LinkBuilderTest extends TestCase
{
    public function testBuildsALinkWithAQuery(): void
    {
        $link = (new LinkBuilder('https://example.test'))->to('/search', ['q' => 'a b']);
        self::assertSame('a%20b', substr((new Uri($link))->getQuery(), 2));
    }

    public function testKeepsTheHost(): void
    {
        self::assertStringStartsWith(
            'https://example.test/about',
            (new LinkBuilder('https://example.test'))->to('about')
        );
    }
}
