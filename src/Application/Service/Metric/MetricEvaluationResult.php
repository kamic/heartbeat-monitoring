<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\DeviceStatus;

/**
 * Aggregiertes Ergebnis der Metrik-Schwellwert-Auswertung für einen Ping (`MetricRuleService`).
 */
final readonly class MetricEvaluationResult
{
    /**
     * @param list<MetricRuleMatch> $matches
     */
    public function __construct(
        public array $matches,
        public ?AlertSeverity $highestSeverity,
        public DeviceStatus $resultingStatus,
    ) {
    }

    public function hasViolations(): bool
    {
        return $this->matches !== [];
    }
}
