<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use App\Domain\Entity\MetricRule;

/**
 * Einzelner ausgelöster Schwellwert-Treffer aus `MetricRuleService::evaluate()`.
 */
final readonly class MetricRuleMatch
{
    public function __construct(
        public MetricRule $rule,
        public MetricValue $metric,
        public string $summary,
    ) {
    }
}
