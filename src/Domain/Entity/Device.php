<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\ScheduleType;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Überwachtes Gerät / Check (`devices`) inkl. Zeitplan, Grace Time, Pause-Modus,
 * Filter-Regeln und aktuellen Metrik-Cache (ADR-07 bis ADR-09).
 */
#[ORM\Entity]
#[ORM\Table(name: 'devices')]
#[ORM\UniqueConstraint(name: 'uniq_devices_location_slug', columns: ['location_id', 'slug'])]
#[ORM\UniqueConstraint(name: 'uniq_devices_ping_uuid', columns: ['ping_uuid'])]
#[ORM\UniqueConstraint(name: 'uniq_devices_ping_token', columns: ['ping_token'])]
#[ORM\Index(name: 'idx_devices_status_due', columns: ['status', 'next_due_at'])]
#[ORM\Index(name: 'idx_devices_location', columns: ['location_id'])]
class Device
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: Location::class)]
    #[ORM\JoinColumn(name: 'location_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private Location $location;

    #[ORM\Column(name: 'name', type: Types::STRING, length: 100)]
    private string $name;

    #[ORM\Column(name: 'placement', type: Types::STRING, length: 100, nullable: true)]
    private ?string $placement = null;

    #[ORM\Column(name: 'slug', type: Types::STRING, length: 80)]
    private string $slug;

    #[ORM\Column(name: 'ping_uuid', type: Types::STRING, length: 36)]
    private string $pingUuid;

    #[ORM\Column(name: 'ping_token', type: Types::STRING, length: 64)]
    private string $pingToken;

    #[ORM\Column(name: 'description', type: Types::TEXT, nullable: true)]
    private ?string $description = null;

    #[ORM\Column(name: 'schedule_type', type: Types::STRING, length: 16, enumType: ScheduleType::class)]
    private ScheduleType $scheduleType = ScheduleType::Simple;

    #[ORM\Column(name: 'interval_seconds', type: Types::INTEGER, nullable: true)]
    private ?int $intervalSeconds = 3600;

    #[ORM\Column(name: 'cron_expression', type: Types::STRING, length: 100, nullable: true)]
    private ?string $cronExpression = null;

    #[ORM\Column(name: 'cron_timezone', type: Types::STRING, length: 64)]
    private string $cronTimezone = 'Europe/Vienna';

    #[ORM\Column(name: 'grace_seconds', type: Types::INTEGER)]
    private int $graceSeconds = 300;

    #[ORM\Column(name: 'filter_rules_json', type: Types::TEXT, nullable: true)]
    private ?string $filterRulesJson = null;

    #[ORM\Column(name: 'status', type: Types::STRING, length: 16, enumType: DeviceStatus::class)]
    private DeviceStatus $status = DeviceStatus::New;

    #[ORM\Column(name: 'is_paused', type: Types::BOOLEAN)]
    private bool $isPaused = false;

    #[ORM\Column(name: 'paused_until', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $pausedUntil = null;

    #[ORM\Column(name: 'last_ping_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastPingAt = null;

    #[ORM\Column(name: 'last_start_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastStartAt = null;

    #[ORM\Column(name: 'last_status_change_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastStatusChangeAt = null;

    #[ORM\Column(name: 'next_due_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $nextDueAt = null;

    #[ORM\Column(name: 'last_alert_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastAlertAt = null;

    #[ORM\Column(name: 'last_metrics_json', type: Types::TEXT, nullable: true)]
    private ?string $lastMetricsJson = null;

    #[ORM\Column(name: 'metric_display_config_json', type: Types::TEXT, nullable: true)]
    private ?string $metricDisplayConfigJson = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    public function __construct(
        Location $location,
        string $name,
        string $slug,
        string $pingUuid,
        string $pingToken,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->location = $location;
        $this->name = $name;
        $this->slug = $slug;
        $this->pingUuid = $pingUuid;
        $this->pingToken = $pingToken;
        $this->createdAt = $timestamp;
        $this->updatedAt = $timestamp;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getLocation(): Location
    {
        return $this->location;
    }

    public function setLocation(Location $location, ?DateTimeImmutable $now = null): void
    {
        $this->location = $location;
        $this->touch($now);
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

    public function getPlacement(): ?string
    {
        return $this->placement;
    }

    public function setPlacement(?string $placement, ?DateTimeImmutable $now = null): void
    {
        $this->placement = $placement;
        $this->touch($now);
    }

    public function getSlug(): string
    {
        return $this->slug;
    }

    public function setSlug(string $slug, ?DateTimeImmutable $now = null): void
    {
        $this->slug = $slug;
        $this->touch($now);
    }

    public function getPingUuid(): string
    {
        return $this->pingUuid;
    }

    public function getPingToken(): string
    {
        return $this->pingToken;
    }

    public function rotatePingToken(string $newPingToken, ?DateTimeImmutable $now = null): void
    {
        $this->pingToken = $newPingToken;
        $this->touch($now);
    }

    public function getDescription(): ?string
    {
        return $this->description;
    }

    public function setDescription(?string $description, ?DateTimeImmutable $now = null): void
    {
        $this->description = $description;
        $this->touch($now);
    }

    public function getScheduleType(): ScheduleType
    {
        return $this->scheduleType;
    }

    public function getIntervalSeconds(): ?int
    {
        return $this->intervalSeconds;
    }

    public function getCronExpression(): ?string
    {
        return $this->cronExpression;
    }

    public function getCronTimezone(): string
    {
        return $this->cronTimezone;
    }

    public function getGraceSeconds(): int
    {
        return $this->graceSeconds;
    }

    public function configureSimpleSchedule(int $intervalSeconds, int $graceSeconds, ?DateTimeImmutable $now = null): void
    {
        $this->scheduleType = ScheduleType::Simple;
        $this->intervalSeconds = $intervalSeconds;
        $this->cronExpression = null;
        $this->graceSeconds = $graceSeconds;
        $this->touch($now);
    }

    public function configureCronSchedule(
        string $cronExpression,
        string $timezone,
        int $graceSeconds,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->scheduleType = ScheduleType::Cron;
        $this->intervalSeconds = null;
        $this->cronExpression = $cronExpression;
        $this->cronTimezone = $timezone;
        $this->graceSeconds = $graceSeconds;
        $this->touch($now);
    }

    public function getFilterRulesJson(): ?string
    {
        return $this->filterRulesJson;
    }

    public function setFilterRulesJson(?string $filterRulesJson, ?DateTimeImmutable $now = null): void
    {
        $this->filterRulesJson = $filterRulesJson;
        $this->touch($now);
    }

    public function getStatus(): DeviceStatus
    {
        return $this->status;
    }

    public function updateStatus(DeviceStatus $status, ?DateTimeImmutable $now = null): void
    {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        if ($this->status !== $status) {
            $this->status = $status;
            $this->lastStatusChangeAt = $timestamp;
        }
        $this->updatedAt = $timestamp;
    }

    public function isPaused(): bool
    {
        return $this->isPaused;
    }

    public function getPausedUntil(): ?DateTimeImmutable
    {
        return $this->pausedUntil;
    }

    public function setPause(bool $paused, ?DateTimeImmutable $pausedUntil = null, ?DateTimeImmutable $now = null): void
    {
        $this->isPaused = $paused;
        $this->pausedUntil = $paused ? $pausedUntil : null;
        $this->touch($now);
    }

    public function getLastPingAt(): ?DateTimeImmutable
    {
        return $this->lastPingAt;
    }

    public function setLastPingAt(?DateTimeImmutable $lastPingAt): void
    {
        $this->lastPingAt = $lastPingAt;
    }

    public function getLastStartAt(): ?DateTimeImmutable
    {
        return $this->lastStartAt;
    }

    public function setLastStartAt(?DateTimeImmutable $lastStartAt): void
    {
        $this->lastStartAt = $lastStartAt;
    }

    public function getLastStatusChangeAt(): ?DateTimeImmutable
    {
        return $this->lastStatusChangeAt;
    }

    public function getNextDueAt(): ?DateTimeImmutable
    {
        return $this->nextDueAt;
    }

    public function setNextDueAt(?DateTimeImmutable $nextDueAt): void
    {
        $this->nextDueAt = $nextDueAt;
    }

    public function getLastAlertAt(): ?DateTimeImmutable
    {
        return $this->lastAlertAt;
    }

    public function setLastAlertAt(?DateTimeImmutable $lastAlertAt): void
    {
        $this->lastAlertAt = $lastAlertAt;
    }

    public function getLastMetricsJson(): ?string
    {
        return $this->lastMetricsJson;
    }

    public function setLastMetricsJson(?string $lastMetricsJson): void
    {
        $this->lastMetricsJson = $lastMetricsJson;
    }

    public function getMetricDisplayConfigJson(): ?string
    {
        return $this->metricDisplayConfigJson;
    }

    public function setMetricDisplayConfigJson(?string $metricDisplayConfigJson, ?DateTimeImmutable $now = null): void
    {
        $this->metricDisplayConfigJson = $metricDisplayConfigJson;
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
