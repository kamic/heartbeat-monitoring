<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use DateTimeImmutable;

/**
 * Strukturiertes Ergebnis eines Komponenten-Update- & CVE-Prüflaufs (ADR-14, T5.6).
 */
final readonly class UpdateCheckReport
{
    public function __construct(
        public bool $executed,
        public int $checkedSources = 0,
        public int $failedSources = 0,
        public int $updatesFound = 0,
        public int $cvesFound = 0,
        public int $cveAlertsSent = 0,
        public int $resolvedCount = 0,
        public ?DateTimeImmutable $checkedAt = null,
        public ?string $skippedReason = null,
    ) {
    }

    public function hasTotalFailure(): bool
    {
        return $this->executed && $this->checkedSources === 0 && $this->failedSources > 0;
    }
}
