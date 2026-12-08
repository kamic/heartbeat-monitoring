<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

/**
 * Kompakte Ergebnis-Zusammenfassung für die 1× tägliche Komponenten-Update-Stufe im Cron-Lauf (ADR-14, T5.5/T5.6).
 */
final readonly class CronUpdateCheckSummary
{
    public function __construct(
        public bool $executed,
        public int $updatesFound = 0,
        public int $cvesFound = 0,
        public ?string $skippedReason = null,
        public bool $failed = false,
    ) {
    }
}
