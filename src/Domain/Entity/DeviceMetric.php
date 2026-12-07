<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Einzelner Zeitreihen-Metrikwert eines Geräts (`device_metrics`, ADR-09).
 *
 * Indiziert auf `(device_id, metric_key, recorded_at)` für performante
 * SVG-Verlaufsdiagramme und auf `recorded_at` für automatisches Retention-Pruning.
 */
#[ORM\Entity]
#[ORM\Table(name: 'device_metrics')]
#[ORM\Index(name: 'idx_device_metrics_device', columns: ['device_id'])]
#[ORM\Index(name: 'idx_device_metrics_series', columns: ['device_id', 'metric_key', 'recorded_at'])]
#[ORM\Index(name: 'idx_device_metrics_recorded_at', columns: ['recorded_at'])]
#[ORM\Index(name: 'idx_device_metrics_ping', columns: ['ping_id'])]
class DeviceMetric
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: Device::class)]
    #[ORM\JoinColumn(name: 'device_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private Device $device;

    #[ORM\ManyToOne(targetEntity: Ping::class)]
    #[ORM\JoinColumn(name: 'ping_id', referencedColumnName: 'id', nullable: true, onDelete: 'CASCADE')]
    private ?Ping $ping;

    #[ORM\Column(name: 'metric_key', type: Types::STRING, length: 64)]
    private string $metricKey;

    #[ORM\Column(name: 'value_numeric', type: Types::FLOAT, nullable: true)]
    private ?float $valueNumeric;

    #[ORM\Column(name: 'value_text', type: Types::STRING, length: 255, nullable: true)]
    private ?string $valueText;

    #[ORM\Column(name: 'unit', type: Types::STRING, length: 32, nullable: true)]
    private ?string $unit;

    #[ORM\Column(name: 'recorded_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $recordedAt;

    public function __construct(
        Device $device,
        ?Ping $ping,
        string $metricKey,
        ?float $valueNumeric = null,
        ?string $valueText = null,
        ?string $unit = null,
        ?DateTimeImmutable $recordedAt = null,
    ) {
        $this->device = $device;
        $this->ping = $ping;
        $this->metricKey = $metricKey;
        $this->valueNumeric = $valueNumeric;
        $this->valueText = $valueText;
        $this->unit = $unit;
        $this->recordedAt = $recordedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getDevice(): Device
    {
        return $this->device;
    }

    public function getPing(): ?Ping
    {
        return $this->ping;
    }

    public function getMetricKey(): string
    {
        return $this->metricKey;
    }

    public function getValueNumeric(): ?float
    {
        return $this->valueNumeric;
    }

    public function getValueText(): ?string
    {
        return $this->valueText;
    }

    public function getUnit(): ?string
    {
        return $this->unit;
    }

    public function getRecordedAt(): DateTimeImmutable
    {
        return $this->recordedAt;
    }
}
