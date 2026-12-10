<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Unveränderliches Ergebnis einer SFTP-autorisierten Datenbank-Wartungsaufgabe (`E-006`).
 */
final readonly class DeployDatabaseTaskResult
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public int $httpStatus,
        public array $payload,
    ) {
    }
}
