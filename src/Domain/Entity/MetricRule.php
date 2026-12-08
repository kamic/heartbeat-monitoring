<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\MetricOperator;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Optionale Schwellwert-Regel für Zusatzmetriken eines Geräts (`metric_rules`, ADR-09).
 */
#[ORM\Entity]
#[ORM\Table(name: 'metric_rules')]
#[ORM\Index(name: 'idx_metric_rules_device', columns: ['device_id'])]
#[ORM\Index(name: 'idx_metric_rules_device_key', columns: ['device_id', 'metric_key'])]
class MetricRule
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: Device::class)]
    #[ORM\JoinColumn(name: 'device_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private Device $device;

    #[ORM\Column(name: 'metric_key', type: Types::STRING, length: 64)]
    private string $metricKey;

    #[ORM\Column(name: 'operator', type: Types::STRING, length: 16, enumType: MetricOperator::class)]
    private MetricOperator $operator;

    #[ORM\Column(name: 'threshold_value', type: Types::STRING, length: 255)]
    private string $thresholdValue;

    #[ORM\Column(name: 'severity', type: Types::STRING, length: 16, enumType: AlertSeverity::class)]
    private AlertSeverity $severity;

    #[ORM\Column(name: 'is_enabled', type: Types::BOOLEAN)]
    private bool $isEnabled;

    #[ORM\Column(name: 'description', type: Types::STRING, length: 255, nullable: true)]
    private ?string $description;

    public function __construct(
        Device $device,
        string $metricKey,
        MetricOperator $operator,
        string $thresholdValue,
        AlertSeverity $severity = AlertSeverity::Warning,
        bool $isEnabled = true,
        ?string $description = null,
    ) {
        $this->device = $device;
        $this->metricKey = $metricKey;
        $this->operator = $operator;
        $this->thresholdValue = $thresholdValue;
        $this->severity = $severity;
        $this->isEnabled = $isEnabled;
        $this->description = $description;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getDevice(): Device
    {
        return $this->device;
    }

    public function getMetricKey(): string
    {
        return $this->metricKey;
    }

    public function getOperator(): MetricOperator
    {
        return $this->operator;
    }

    public function getThresholdValue(): string
    {
        return $this->thresholdValue;
    }

    public function getSeverity(): AlertSeverity
    {
        return $this->severity;
    }

    public function isEnabled(): bool
    {
        return $this->isEnabled;
    }

    public function setEnabled(bool $enabled): void
    {
        $this->isEnabled = $enabled;
    }

    public function update(
        string $metricKey,
        MetricOperator $operator,
        string $thresholdValue,
        AlertSeverity $severity,
        bool $isEnabled,
        ?string $description,
    ): void {
        $this->metricKey = $metricKey;
        $this->operator = $operator;
        $this->thresholdValue = $thresholdValue;
        $this->severity = $severity;
        $this->isEnabled = $isEnabled;
        $this->description = $description;
    }

    public function getDescription(): ?string
    {
        return $this->description;
    }
}
