<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Interne Transport-Anfrage nach abgeschlossener SSRF- und DNS-Prüfung.
 */
final readonly class HttpTransportRequest
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public string $method,
        public ValidatedTarget $target,
        public array $headers,
        public ?string $body,
        public int $connectTimeoutSeconds,
        public int $timeoutSeconds,
        public int $maxResponseBytes,
    ) {
    }
}
