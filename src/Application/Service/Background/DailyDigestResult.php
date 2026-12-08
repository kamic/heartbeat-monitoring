<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

/**
 * Ergebnis-Zusammenfassung eines `DailyDigestService`-Laufs (T5.4).
 */
final readonly class DailyDigestResult
{
    public function __construct(
        public bool $executed,
        public int $recipientsTotal = 0,
        public int $sentCount = 0,
        public int $failedCount = 0,
        public ?string $digestDate = null,
        public ?string $skippedReason = null,
    ) {
    }
}
