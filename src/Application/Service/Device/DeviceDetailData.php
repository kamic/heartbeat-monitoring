<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Domain\Entity\MetricRule;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\ScheduleType;
use App\View\SvgMetricChart;
use DateTimeImmutable;

/**
 * BOPLA-sicheres View-DTO für die Geräte-Detailseite (`/devices/{id}`, T6.3).
 *
 * Sicherheitsgarantie (OWASP ASVS 5.0.0 V8.2.2, V8.2.3):
 * - Sämtliche sensiblen Token-/Endpunktfelder (`pingUuid`, `pingToken`, `endpointGuides`,
 *   `disabledAdapterLabels`, `filterRulesSummary`) sind für `Viewer` strikt `null` bzw. leer.
 */
final readonly class DeviceDetailData
{
    /**
     * @param list<DeviceMetricCard> $currentMetrics
     * @param list<SvgMetricChart> $metricCharts
     * @param list<DevicePingHistoryItem> $pingHistory
     * @param list<MetricRule> $metricRules
     * @param list<DeviceEndpointGuide> $endpointGuides
     * @param list<string> $disabledAdapterLabels
     * @param list<string> $filterRulesSummary
     */
    public function __construct(
        public string $appName,
        public int $deviceId,
        public int $locationId,
        public string $locationName,
        public string $name,
        public ?string $placement,
        public string $slug,
        public ?string $description,
        public DeviceStatus $rawStatus,
        public DeviceStatus $effectiveStatus,
        public bool $isPaused,
        public bool $isLocationPaused,
        public bool $isEffectivelyPaused,
        public ?DateTimeImmutable $pausedUntil,
        public ?DateTimeImmutable $locationPausedUntil,
        public ScheduleType $scheduleType,
        public string $scheduleSummary,
        public ?string $cronExpression,
        public string $cronTimezone,
        public int $graceSeconds,
        public string $graceSummary,
        public ?DateTimeImmutable $lastPingAt,
        public ?DateTimeImmutable $nextDueAt,
        public string $selectedRange,
        public array $currentMetrics,
        public array $metricCharts,
        public array $pingHistory,
        public array $metricRules,
        public int $maxMetricRules,
        public ?string $pingUuid,
        public ?string $pingToken,
        public array $endpointGuides,
        public array $disabledAdapterLabels,
        public array $filterRulesSummary,
        public int $totalCurrentMetricsCount = 0,
        public int $totalChartMetricsCount = 0,
        public bool $hasCustomMetricDisplay = false,
    ) {
    }
}
