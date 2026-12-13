<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use App\Domain\Enum\CloudBackupProvider;

/**
 * Einheitliche Schnittstelle für Cloud-Backup-Speicheradapter (E-017).
 *
 * Alle Implementierungen nutzen ausschließlich `SafeHttpClientInterface` (HTTPS-only,
 * TLS >= 1.2, DNS-Pinning, SSRF-Schutz, keine HTTP-Redirects).
 */
interface CloudBackupStorageAdapterInterface
{
    public function getProvider(): CloudBackupProvider;

    /**
     * Prüft Zugangsdaten und Erreichbarkeit des konfigurierten Ziels.
     *
     * @param array<string, mixed> $config
     *
     * @return string Kurze, sichere Statusmeldung für die UI (ohne Secrets)
     */
    public function testConnection(array $config): string;

    /**
     * Lädt eine verschlüsselte `.hbbak`-Datei hoch.
     *
     * @param array<string, mixed> $config
     */
    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile;

    /**
     * Listet alle verwalteten Heartbeat-Backups (`heartbeat-backup-*.hbbak`) im Zielordner auf,
     * absteigend sortiert nach Änderungsdatum (neueste zuerst).
     *
     * @param array<string, mixed> $config
     *
     * @return list<CloudBackupFile>
     */
    public function listBackups(array $config): array;

    /**
     * Löscht eine einzelne Backup-Datei anhand ihrer Provider-spezifischen ID/Pfadangabe.
     *
     * @param array<string, mixed> $config
     */
    public function deleteBackup(array $config, string $remoteId): void;
}
