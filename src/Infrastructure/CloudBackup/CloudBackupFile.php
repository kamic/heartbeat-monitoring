<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use DateTimeImmutable;

/**
 * Repräsentiert eine gespeicherte `.hbbak`-Backup-Datei bei einem Cloud-Provider (E-017).
 */
final readonly class CloudBackupFile
{
    public function __construct(
        public string $remoteId,
        public string $filename,
        public int $sizeBytes,
        public DateTimeImmutable $modifiedAtUtc,
    ) {
    }
}
