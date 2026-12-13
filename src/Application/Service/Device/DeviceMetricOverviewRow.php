<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use DateTimeImmutable;

/**
 * Zeile der kompakten Metrik-Übersichts- & Konfigurationsmatrix auf `/devices/{id}/metrics` (E-013).
 */
final readonly class DeviceMetricOverviewRow
{
    public function __construct(
        public string $key,
        public string $displayValue,
        public ?string $unit,
        public bool $isNumeric,
        public ?DateTimeImmutable $recordedAt,
        public bool $hasHistorySeries,
        public ?string $activeRuleSeverity,
        public ?string $activeRuleSummary,
        public bool $inPreview,
        public bool $inOverviewCharts,
        public bool $isPinnedPreview,
        public bool $isPinnedChart,
    ) {
    }
}
