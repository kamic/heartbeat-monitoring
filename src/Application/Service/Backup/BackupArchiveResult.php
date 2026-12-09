<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use DateTimeImmutable;

/**
 * Unveränderliches Ergebnis eines Backup- oder SQL-Exports (T6.7).
 */
final readonly class BackupArchiveResult
{
    /**
     * @param array<string, int> $tableCounts
     */
    public function __construct(
        public string $content,
        public string $filename,
        public string $contentType,
        public string $contentDisposition,
        public int $sizeBytes,
        public int $uncompressedBytes,
        public array $tableCounts,
        public string $schemaVersion,
        public DateTimeImmutable $createdAt,
        public bool $encrypted,
    ) {
    }
}
