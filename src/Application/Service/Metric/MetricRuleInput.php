<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\MetricOperator;

/**
 * Validierter Eingabe-DTO zum Anlegen/Aktualisieren einer Metrik-Schwellwertregel (`MetricRuleService`).
 */
final readonly class MetricRuleInput
{
    public function __construct(
        public string $metricKey,
        public MetricOperator $operator,
        public string $thresholdValue,
        public AlertSeverity $severity = AlertSeverity::Warning,
        public bool $isEnabled = true,
        public ?string $description = null,
    ) {
    }
}
