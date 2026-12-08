<?php

declare(strict_types=1);

namespace App\View;

/**
 * Optionale Schwellwert-Referenzlinie innerhalb eines SVG-Verlaufsdiagramms (T6.3).
 */
final readonly class SvgMetricChartThreshold
{
    public function __construct(
        public float $value,
        public string $severity,
        public string $label,
    ) {
    }
}
