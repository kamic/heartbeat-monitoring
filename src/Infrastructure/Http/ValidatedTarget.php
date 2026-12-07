<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Validierte Ziel-Adresse inkl. vorab aufgelöster & geprüfter IP-Adresse (Schutz vor DNS-Rebinding).
 */
final readonly class ValidatedTarget
{
    /**
     * @param non-empty-list<string> $resolvedIps
     */
    public function __construct(
        public string $url,
        public string $host,
        public int $port,
        public string $pinnedIp,
        public array $resolvedIps,
    ) {
    }
}
