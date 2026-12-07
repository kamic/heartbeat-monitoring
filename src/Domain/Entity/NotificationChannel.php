<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\NotificationChannelType;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Benutzerspezifischer Alarmierungskanal (`notification_channels`, ADR-10).
 *
 * Zugangsdaten/Tokens werden ausschließlich libsodium-verschlüsselt in `config_enc` abgelegt.
 */
#[ORM\Entity]
#[ORM\Table(name: 'notification_channels')]
#[ORM\Index(name: 'idx_notification_channels_user', columns: ['user_id'])]
#[ORM\Index(name: 'idx_notification_channels_user_enabled', columns: ['user_id', 'is_enabled'])]
class NotificationChannel
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    #[ORM\Column(name: 'type', type: Types::STRING, length: 24, enumType: NotificationChannelType::class)]
    private NotificationChannelType $type;

    #[ORM\Column(name: 'label', type: Types::STRING, length: 100)]
    private string $label;

    #[ORM\Column(name: 'config_enc', type: Types::TEXT)]
    private string $configEnc;

    #[ORM\Column(name: 'is_enabled', type: Types::BOOLEAN)]
    private bool $isEnabled = true;

    #[ORM\Column(name: 'is_fallback_email', type: Types::BOOLEAN)]
    private bool $isFallbackEmail = false;

    #[ORM\Column(name: 'notify_on_down', type: Types::BOOLEAN)]
    private bool $notifyOnDown = true;

    #[ORM\Column(name: 'notify_on_warning', type: Types::BOOLEAN)]
    private bool $notifyOnWarning = true;

    #[ORM\Column(name: 'notify_on_up', type: Types::BOOLEAN)]
    private bool $notifyOnUp = true;

    #[ORM\Column(name: 'repeat_interval_minutes', type: Types::INTEGER)]
    private int $repeatIntervalMinutes = 0;

    #[ORM\Column(name: 'scope_json', type: Types::TEXT, nullable: true)]
    private ?string $scopeJson = null;

    #[ORM\Column(name: 'last_error', type: Types::STRING, length: 500, nullable: true)]
    private ?string $lastError = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    public function __construct(
        User $user,
        NotificationChannelType $type,
        string $label,
        string $configEnc,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->user = $user;
        $this->type = $type;
        $this->label = $label;
        $this->configEnc = $configEnc;
        $this->createdAt = $timestamp;
        $this->updatedAt = $timestamp;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getUser(): User
    {
        return $this->user;
    }

    public function getType(): NotificationChannelType
    {
        return $this->type;
    }

    public function getLabel(): string
    {
        return $this->label;
    }

    public function setLabel(string $label, ?DateTimeImmutable $now = null): void
    {
        $this->label = $label;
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

    public function isEnabled(): bool
    {
        return $this->isEnabled;
    }

    public function setEnabled(bool $enabled, ?DateTimeImmutable $now = null): void
    {
        $this->isEnabled = $enabled;
        $this->touch($now);
    }

    public function isFallbackEmail(): bool
    {
        return $this->isFallbackEmail;
    }

    public function setFallbackEmail(bool $fallbackEmail, ?DateTimeImmutable $now = null): void
    {
        $this->isFallbackEmail = $fallbackEmail;
        $this->touch($now);
    }

    public function shouldNotifyOnDown(): bool
    {
        return $this->notifyOnDown;
    }

    public function shouldNotifyOnWarning(): bool
    {
        return $this->notifyOnWarning;
    }

    public function shouldNotifyOnUp(): bool
    {
        return $this->notifyOnUp;
    }

    public function configureTriggers(
        bool $onDown,
        bool $onWarning,
        bool $onUp,
        int $repeatIntervalMinutes = 0,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->notifyOnDown = $onDown;
        $this->notifyOnWarning = $onWarning;
        $this->notifyOnUp = $onUp;
        $this->repeatIntervalMinutes = $repeatIntervalMinutes;
        $this->touch($now);
    }

    public function getRepeatIntervalMinutes(): int
    {
        return $this->repeatIntervalMinutes;
    }

    public function getScopeJson(): ?string
    {
        return $this->scopeJson;
    }

    public function setScopeJson(?string $scopeJson, ?DateTimeImmutable $now = null): void
    {
        $this->scopeJson = $scopeJson;
        $this->touch($now);
    }

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    public function setLastError(?string $lastError, ?DateTimeImmutable $now = null): void
    {
        $this->lastError = $lastError;
        $this->touch($now);
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getUpdatedAt(): DateTimeImmutable
    {
        return $this->updatedAt;
    }

    private function touch(?DateTimeImmutable $now): void
    {
        $this->updatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
