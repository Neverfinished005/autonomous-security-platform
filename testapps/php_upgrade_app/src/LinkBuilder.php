<?php

declare(strict_types=1);

namespace Links;

use GuzzleHttp\Psr7\Uri;

final class LinkBuilder
{
    public function __construct(private readonly string $base)
    {
    }

    /** @param array<string, string> $query */
    public function to(string $path, array $query = []): string
    {
        $uri = (new Uri($this->base))->withPath('/' . ltrim($path, '/'));
        return (string) Uri::withQueryValues($uri, $query);
    }
}
