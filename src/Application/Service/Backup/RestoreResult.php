<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

/**
 * Unveränderliches Ergebnis einer erfolgreichen Backup-Wiederherstellung (T6.7).
 */
final readonly class RestoreResult
{
    /**
     * @param array<string, int> $tableCounts
     */
    public function __construct(
        public string $schemaVersion,
        public string $backupCreatedAt,
        public array $tableCounts,
        public int $reEncryptedSettingsCount,
        public int $reEncryptedTotpCount,
        public int $reEncryptedChannelsCount,
        public ?string $generatedMasterKeyHex,
        public int $restoredUserCount,
        public int $restoredLocationCount,
        public int $restoredDeviceCount,
    ) {
    }
}
