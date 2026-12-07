<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Schlüssel-Wert-Anwendungseinstellungen in MySQL (`app_settings`, ADR-06).
 *
 * Sensible Werte (z. B. SMTP/IMAP-Passwörter) werden mit `isEncrypted = true`
 * libsodium-verschlüsselt gespeichert.
 */
#[ORM\Entity]
#[ORM\Table(name: 'app_settings')]
class AppSetting
{
    #[ORM\Id]
    #[ORM\Column(name: 'setting_key', type: Types::STRING, length: 100)]
    private string $settingKey;

    #[ORM\Column(name: 'setting_value', type: Types::TEXT, nullable: true)]
    private ?string $settingValue;

    #[ORM\Column(name: 'is_encrypted', type: Types::BOOLEAN)]
    private bool $isEncrypted;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    public function __construct(
        string $settingKey,
        ?string $settingValue,
        bool $isEncrypted = false,
        ?DateTimeImmutable $updatedAt = null,
    ) {
        $this->settingKey = $settingKey;
        $this->settingValue = $settingValue;
        $this->isEncrypted = $isEncrypted;
        $this->updatedAt = $updatedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getSettingKey(): string
    {
        return $this->settingKey;
    }

    public function getSettingValue(): ?string
    {
        return $this->settingValue;
    }

    public function isEncrypted(): bool
    {
        return $this->isEncrypted;
    }

    public function getUpdatedAt(): DateTimeImmutable
    {
        return $this->updatedAt;
    }

    public function updateValue(?string $value, bool $isEncrypted, ?DateTimeImmutable $updatedAt = null): void
    {
        $this->settingValue = $value;
        $this->isEncrypted = $isEncrypted;
        $this->updatedAt = $updatedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
