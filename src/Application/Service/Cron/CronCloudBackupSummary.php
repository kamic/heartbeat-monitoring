<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

/**
 * Kompakte Ergebnis-Zusammenfassung für die automatisierte Cloud-Backup-Stufe im Cron-Lauf (E-017).
 */
final readonly class CronCloudBackupSummary
{
    public function __construct(
        public bool $executed,
        public int $succeededTargets = 0,
        public int $failedTargets = 0,
        public ?string $skippedReason = null,
        public bool $failed = false,
    ) {
    }
}
