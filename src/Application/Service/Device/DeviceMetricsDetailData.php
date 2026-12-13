<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Application\Service\Metric\MetricDisplayConfig;
use App\Domain\Enum\DeviceStatus;
use App\View\SvgMetricChart;

/**
 * BOPLA-sicheres View-DTO für die Metriken-Detailseite (`/devices/{id}/metrics`, E-013).
 */
final readonly class DeviceMetricsDetailData
{
    /**
     * @param list<string> $availableMetricKeys
     * @param list<DeviceMetricOverviewRow> $overviewRows
     * @param list<SvgMetricChart> $metricCharts
     * @param list<DeviceMetricHistoryRow> $historyRows
     */
    public function __construct(
        public string $appName,
        public int $deviceId,
        public int $locationId,
        public string $locationName,
        public string $deviceName,
        public string $slug,
        public DeviceStatus $effectiveStatus,
        public string $selectedRange,
        public ?string $selectedMetric,
        public array $availableMetricKeys,
        public MetricDisplayConfig $displayConfig,
        public int $maxPreviewKeys,
        public int $maxOverviewChartKeys,
        public array $overviewRows,
        public array $metricCharts,
        public array $historyRows,
        public int $historyTotal,
        public int $historyPage,
        public int $historyPageSize,
        public int $historyTotalPages,
        public bool $isAdmin,
    ) {
    }
}
