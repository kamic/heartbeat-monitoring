<?php

declare(strict_types=1);

namespace App\View;

use DateTimeImmutable;

/**
 * Fertig gerendertes, CSP- & XSS-sicheres lokales SVG-Verlaufsdiagramm für eine numerische Metrik (T6.3).
 */
final readonly class SvgMetricChart
{
    public function __construct(
        public string $metricKey,
        public ?string $unit,
        public string $rangeKey,
        public int $pointCount,
        public string $latestValueFormatted,
        public string $minValueFormatted,
        public string $maxValueFormatted,
        public string $avgValueFormatted,
        public DateTimeImmutable $latestRecordedAt,
        public string $svgMarkup,
    ) {
    }
}
