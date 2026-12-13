<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

/**
 * Ergebnis eines Multi-Cloud-Backup-Laufs (manuell oder geplant, E-017).
 */
final readonly class CloudBackupRunResult
{
    /**
     * @param list<array{target_id: int, name: string, provider: string, status: string, message: string, deleted_old: int}> $targetResults
     */
    public function __construct(
        public string $archiveFilename,
        public int $archiveBytes,
        public int $succeededTargets,
        public int $failedTargets,
        public int $deletedOldCount,
        public array $targetResults,
    ) {
    }
}
