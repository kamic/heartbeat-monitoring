<?php

declare(strict_types=1);

namespace App\View;

use DateTimeImmutable;

/**
 * Einzelner numerischer Messpunkt für ein lokales SVG-Verlaufsdiagramm (T6.3).
 */
final readonly class SvgMetricChartPoint
{
    public function __construct(
        public DateTimeImmutable $recordedAt,
        public float $value,
    ) {
    }
}
