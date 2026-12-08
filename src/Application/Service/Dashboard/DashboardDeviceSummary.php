<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

use App\Domain\Enum\DeviceStatus;
use DateTimeImmutable;

/**
 * BOPLA-sicheres View-Model für ein einzelnes Gerät auf Dashboard & Standort-Detailseite (T6.2).
 *
 * Enthält bewusst niemals `ping_uuid`, `ping_token` oder `filter_rules_json` (ASVS V8.2.3).
 */
final readonly class DashboardDeviceSummary
{
    /**
     * @param list<DashboardMetricPreview> $metricPreviews
     */
    public function __construct(
        public int $id,
        public int $locationId,
        public string $name,
        public ?string $placement,
        public string $slug,
        public DeviceStatus $rawStatus,
        public DeviceStatus $effectiveStatus,
        public bool $isPaused,
        public bool $isEffectivelyPaused,
        public ?DateTimeImmutable $pausedUntil,
        public ?DateTimeImmutable $lastPingAt,
        public ?DateTimeImmutable $nextDueAt,
        public array $metricPreviews,
    ) {
    }
}
