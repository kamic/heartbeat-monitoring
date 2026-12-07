<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Unveränderliche Antwort einer ausgehenden HTTP-Anfrage.
 */
final readonly class HttpResponse
{
    /**
     * @param array<string, string> $headers Normalisierte Header (Schlüssel in Kleinschreibung)
     */
    public function __construct(
        public int $statusCode,
        public string $body,
        public array $headers = [],
    ) {
    }

    public function isSuccessful(): bool
    {
        return $this->statusCode >= 200 && $this->statusCode < 300;
    }

    public function getHeader(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }
}
