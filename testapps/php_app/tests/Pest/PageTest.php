<?php

declare(strict_types=1);

use Notes\Page;

it('lists notes', function () {
    expect(Page::list(['a', 'b']))->toBe('<ul><li>a</li><li>b</li></ul>');
});

it('escapes notes', function (string $text, string $shown) {
    expect(Page::list([$text]))->toContain($shown);
})->with([
    'a tag' => ['<b>', '&lt;b&gt;'],
    'an ampersand' => ['a & b', 'a &amp; b'],
]);
