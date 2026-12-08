<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Erkanntes PHP-/Composer-Update oder Sicherheits-Advisory (`component_updates`, 17. Tabelle, ADR-14).
 *
 * Speichert deduplizierte Update- & CVE-Funde inkl. Benachrichtigungs-Zeitstempel
 * (sofortiger CVE-Alarm + 7-Tage-Wiederholung, 1×-Hinweis pro regulärer Version im Tagesbericht)
 * sowie Admin-Quittierung (`acknowledged_version`) und zeitlich begrenztem Snooze (`snoozed_until`).
 */
#[ORM\Entity]
#[ORM\Table(name: 'component_updates')]
#[ORM\UniqueConstraint(
    name: 'uniq_component_updates_identity',
    columns: ['component_type', 'component_name', 'update_type', 'advisory_id'],
)]
#[ORM\Index(name: 'idx_component_updates_type_severity', columns: ['update_type', 'severity'])]
#[ORM\Index(name: 'idx_component_updates_last_checked', columns: ['last_checked_at'])]
class ComponentUpdate
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'component_type', type: Types::STRING, length: 20, enumType: ComponentType::class)]
    private ComponentType $componentType;

    #[ORM\Column(name: 'component_name', type: Types::STRING, length: 120)]
    private string $componentName;

    #[ORM\Column(name: 'installed_version', type: Types::STRING, length: 64)]
    private string $installedVersion;

    #[ORM\Column(name: 'latest_version', type: Types::STRING, length: 64)]
    private string $latestVersion;

    #[ORM\Column(name: 'update_type', type: Types::STRING, length: 20, enumType: ComponentUpdateType::class)]
    private ComponentUpdateType $updateType;

    #[ORM\Column(name: 'advisory_id', type: Types::STRING, length: 100, nullable: true)]
    private ?string $advisoryId;

    #[ORM\Column(name: 'advisory_title', type: Types::STRING, length: 255, nullable: true)]
    private ?string $advisoryTitle;

    #[ORM\Column(name: 'advisory_url', type: Types::STRING, length: 500, nullable: true)]
    private ?string $advisoryUrl;

    #[ORM\Column(name: 'severity', type: Types::STRING, length: 20, enumType: ComponentUpdateSeverity::class)]
    private ComponentUpdateSeverity $severity;

    #[ORM\Column(name: 'first_detected_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $firstDetectedAt;

    #[ORM\Column(name: 'last_checked_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $lastCheckedAt;

    #[ORM\Column(name: 'last_notified_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastNotifiedAt = null;

    #[ORM\Column(name: 'acknowledged_version', type: Types::STRING, length: 64, nullable: true)]
    private ?string $acknowledgedVersion = null;

    #[ORM\Column(name: 'snoozed_until', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $snoozedUntil = null;

    public function __construct(
        ComponentType $componentType,
        string $componentName,
        string $installedVersion,
        string $latestVersion,
        ComponentUpdateType $updateType,
        ComponentUpdateSeverity $severity = ComponentUpdateSeverity::Info,
        ?string $advisoryId = null,
        ?string $advisoryTitle = null,
        ?string $advisoryUrl = null,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $this->componentType = $componentType;
        $this->componentName = $componentName;
        $this->installedVersion = $installedVersion;
        $this->latestVersion = $latestVersion;
        $this->updateType = $updateType;
        $this->severity = $severity;
        $this->advisoryId = $advisoryId;
        $this->advisoryTitle = $advisoryTitle;
        $this->advisoryUrl = $advisoryUrl;
        $this->firstDetectedAt = $timestamp;
        $this->lastCheckedAt = $timestamp;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getComponentType(): ComponentType
    {
        return $this->componentType;
    }

    public function getComponentName(): string
    {
        return $this->componentName;
    }

    public function getInstalledVersion(): string
    {
        return $this->installedVersion;
    }

    public function getLatestVersion(): string
    {
        return $this->latestVersion;
    }

    public function getUpdateType(): ComponentUpdateType
    {
        return $this->updateType;
    }

    public function getAdvisoryId(): ?string
    {
        return $this->advisoryId;
    }

    public function getAdvisoryTitle(): ?string
    {
        return $this->advisoryTitle;
    }

    public function getAdvisoryUrl(): ?string
    {
        return $this->advisoryUrl;
    }

    public function getSeverity(): ComponentUpdateSeverity
    {
        return $this->severity;
    }

    public function getFirstDetectedAt(): DateTimeImmutable
    {
        return $this->firstDetectedAt;
    }

    public function getLastCheckedAt(): DateTimeImmutable
    {
        return $this->lastCheckedAt;
    }

    public function getLastNotifiedAt(): ?DateTimeImmutable
    {
        return $this->lastNotifiedAt;
    }

    public function getAcknowledgedVersion(): ?string
    {
        return $this->acknowledgedVersion;
    }

    public function getSnoozedUntil(): ?DateTimeImmutable
    {
        return $this->snoozedUntil;
    }

    /**
     * Erzeugt einen deterministischen Deduplizierungsschlüssel identisch zum DB-Unique-Index.
     */
    public function getIdentityKey(): string
    {
        return self::buildIdentityKey(
            $this->componentType,
            $this->componentName,
            $this->updateType,
            $this->advisoryId,
        );
    }

    public static function buildIdentityKey(
        ComponentType $componentType,
        string $componentName,
        ComponentUpdateType $updateType,
        ?string $advisoryId,
    ): string {
        return sprintf(
            '%s|%s|%s|%s',
            $componentType->value,
            strtolower($componentName),
            $updateType->value,
            $advisoryId ?? '',
        );
    }

    /**
     * Aktualisiert einen bestehenden Update-/CVE-Eintrag nach erneutem Check.
     *
     * Erscheint eine neue `latestVersion`, wird `lastNotifiedAt` zurückgesetzt, sodass die
     * neue Version (auch nach vorheriger Quittierung einer älteren Version) erneut 1× gemeldet wird.
     */
    public function refreshFromCheck(
        string $installedVersion,
        string $latestVersion,
        ComponentUpdateSeverity $severity,
        ?string $advisoryTitle,
        ?string $advisoryUrl,
        DateTimeImmutable $checkedAt,
    ): void {
        $utcCheckedAt = $checkedAt->setTimezone(new DateTimeZone('UTC'));
        $versionChanged = $this->latestVersion !== $latestVersion;

        $this->installedVersion = $installedVersion;
        $this->latestVersion = $latestVersion;
        $this->severity = $severity;
        $this->advisoryTitle = $advisoryTitle;
        $this->advisoryUrl = $advisoryUrl;
        $this->lastCheckedAt = $utcCheckedAt;

        if ($versionChanged) {
            $this->lastNotifiedAt = null;
        }
    }

    public function markNotified(DateTimeImmutable $notifiedAt): void
    {
        $this->lastNotifiedAt = $notifiedAt->setTimezone(new DateTimeZone('UTC'));
    }

    /**
     * Quittiert exakt die aktuelle Zielversion (unterdrückt Hinweise bis zur nächsten neueren Version).
     */
    public function acknowledgeCurrentVersion(): void
    {
        $this->acknowledgedVersion = $this->latestVersion;
        $this->snoozedUntil = null;
    }

    /**
     * Unterdrückt Hinweise zeitlich begrenzt bis zum angegebenen UTC-Zeitpunkt.
     */
    public function snoozeUntil(DateTimeImmutable $until): void
    {
        $this->snoozedUntil = $until->setTimezone(new DateTimeZone('UTC'));
    }

    /**
     * Hebt Quittierung und Snooze vollständig auf.
     */
    public function clearSuppression(): void
    {
        $this->acknowledgedVersion = null;
        $this->snoozedUntil = null;
    }

    /**
     * Prüft, ob der Eintrag zum angegebenen Zeitpunkt quittiert oder noch aktiv gesnoozt ist.
     */
    public function isSuppressed(DateTimeImmutable $utcNow): bool
    {
        if ($this->acknowledgedVersion !== null && $this->acknowledgedVersion === $this->latestVersion) {
            return true;
        }

        if ($this->snoozedUntil !== null) {
            $snoozedUtc = $this->snoozedUntil->setTimezone(new DateTimeZone('UTC'));
            if ($snoozedUtc > $utcNow->setTimezone(new DateTimeZone('UTC'))) {
                return true;
            }
        }

        return false;
    }
}
