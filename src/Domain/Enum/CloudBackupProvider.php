<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Unterstützte Cloud-Speicher-Provider für automatisierte verschlüsselte Backups (E-017).
 */
enum CloudBackupProvider: string
{
    case GoogleDrive = 'google_drive';
    case S3 = 's3';
    case WebDav = 'webdav';
    case Dropbox = 'dropbox';

    public function label(): string
    {
        return match ($this) {
            self::GoogleDrive => 'Google Drive',
            self::S3 => 'S3-kompatibel (AWS / R2 / B2 / Hetzner / MinIO)',
            self::WebDav => 'WebDAV (Nextcloud / Storage Box / HiDrive)',
            self::Dropbox => 'Dropbox',
        };
    }

    public function shortLabel(): string
    {
        return match ($this) {
            self::GoogleDrive => 'Google Drive',
            self::S3 => 'S3-kompatibel',
            self::WebDav => 'WebDAV',
            self::Dropbox => 'Dropbox',
        };
    }

    public function supportsOAuth(): bool
    {
        return match ($this) {
            self::GoogleDrive, self::Dropbox => true,
            self::S3, self::WebDav => false,
        };
    }
}
