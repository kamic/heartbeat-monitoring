<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\CloudBackupProvider;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Konfiguriertes Cloud-Backup-Ziel (`cloud_backup_targets`, E-017).
 *
 * Alle Provider-Zugangsdaten (OAuth2 Client Secret, Refresh Token, S3 Secret Access Key,
 * WebDAV-Passwort) werden ausschließlich libsodium-verschlüsselt in `config_enc` abgelegt
 * (AAD: `cloud_backup_targets:provider:<provider>`, ASVS V11.3.2 / V13.3.1).
 */
#[ORM\Entity]
#[ORM\Table(name: 'cloud_backup_targets')]
#[ORM\Index(name: 'idx_cloud_backup_targets_enabled', columns: ['is_enabled'])]
class CloudBackupTarget
{
    public const int DEFAULT_RETENTION_COUNT = 14;
    public const int MIN_RETENTION_COUNT = 1;
    public const int MAX_RETENTION_COUNT = 365;

    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'name', type: Types::STRING, length: 100)]
    private string $name;

    #[ORM\Column(name: 'provider', type: Types::STRING, length: 24, enumType: CloudBackupProvider::class)]
    private CloudBackupProvider $provider;

    #[ORM\Column(name: 'is_enabled', type: Types::BOOLEAN)]
    private bool $isEnabled = true;

    #[ORM\Column(name: 'config_enc', type: Types::TEXT)]
    private string $configEnc;

    #[ORM\Column(name: 'retention_count', type: Types::INTEGER)]
    private int $retentionCount = self::DEFAULT_RETENTION_COUNT;

    #[ORM\Column(name: 'last_status', type: Types::STRING, length: 16, nullable: true)]
    private ?string $lastStatus = null;

    #[ORM\Column(name: 'last_run_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastRunAt = null;

    #[ORM\Column(name: 'last_backup_filename', type: Types::STRING, length: 191, nullable: true)]
    private ?string $lastBackupFilename = null;

    #[ORM\Column(name: 'last_backup_bytes', type: Types::INTEGER, nullable: true)]
    private ?int $lastBackupBytes = null;

    #[ORM\Column(name: 'last_error', type: Types::STRING, length: 500, nullable: true)]
    private ?string $lastError = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    public function __construct(
        string $name,
        CloudBackupProvider $provider,
        string $configEnc,
        int $retentionCount = self::DEFAULT_RETENTION_COUNT,
        bool $isEnabled = true,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $this->name = $name;
        $this->provider = $provider;
        $this->configEnc = $configEnc;
        $this->retentionCount = max(self::MIN_RETENTION_COUNT, min(self::MAX_RETENTION_COUNT, $retentionCount));
        $this->isEnabled = $isEnabled;
        $this->createdAt = $timestamp;
        $this->updatedAt = $timestamp;
    }

    public static function buildConfigAad(CloudBackupProvider $provider): string
    {
        return 'cloud_backup_targets:provider:' . $provider->value;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function setName(string $name, ?DateTimeImmutable $now = null): void
    {
        $this->name = $name;
        $this->touch($now);
    }

    public function getProvider(): CloudBackupProvider
    {
        return $this->provider;
    }

    public function isEnabled(): bool
    {
        return $this->isEnabled;
    }

    public function setEnabled(bool $isEnabled, ?DateTimeImmutable $now = null): void
    {
        $this->isEnabled = $isEnabled;
        $this->touch($now);
    }

    public function getConfigEnc(): string
    {
        return $this->configEnc;
    }

    public function setConfigEnc(string $configEnc, ?DateTimeImmutable $now = null): void
    {
        $this->configEnc = $configEnc;
        $this->touch($now);
    }

    public function getRetentionCount(): int
    {
        return $this->retentionCount;
    }

    public function setRetentionCount(int $retentionCount, ?DateTimeImmutable $now = null): void
    {
        $this->retentionCount = max(self::MIN_RETENTION_COUNT, min(self::MAX_RETENTION_COUNT, $retentionCount));
        $this->touch($now);
    }

    public function getLastStatus(): ?string
    {
        return $this->lastStatus;
    }

    public function getLastRunAt(): ?DateTimeImmutable
    {
        return $this->lastRunAt;
    }

    public function getLastBackupFilename(): ?string
    {
        return $this->lastBackupFilename;
    }

    public function getLastBackupBytes(): ?int
    {
        return $this->lastBackupBytes;
    }

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    public function recordSuccess(string $filename, int $bytes, ?DateTimeImmutable $now = null): void
    {
        $timestamp = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $this->lastStatus = 'ok';
        $this->lastRunAt = $timestamp;
        $this->lastBackupFilename = mb_substr($filename, 0, 191, 'UTF-8');
        $this->lastBackupBytes = max(0, $bytes);
        $this->lastError = null;
        $this->updatedAt = $timestamp;
    }

    public function recordFailure(string $errorMessage, ?DateTimeImmutable $now = null): void
    {
        $timestamp = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $this->lastStatus = 'error';
        $this->lastRunAt = $timestamp;
        $this->lastError = mb_substr($errorMessage, 0, 500, 'UTF-8');
        $this->updatedAt = $timestamp;
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getUpdatedAt(): DateTimeImmutable
    {
        return $this->updatedAt;
    }

    private function touch(?DateTimeImmutable $now = null): void
    {
        $this->updatedAt = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
