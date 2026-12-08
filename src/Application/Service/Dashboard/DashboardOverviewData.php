<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

use App\Application\Service\Cron\CronLockStatus;

/**
 * Aggregierte Daten für das Übersichts-Dashboard (`/`, T6.2).
 */
final readonly class DashboardOverviewData
{
    /**
     * @param array{locations: int, devices: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $kpis
     * @param array{total_open: int, security_open: int, regular_open: int, acknowledged_count: int}|null $updateBanner
     * @param list<DashboardLocationCard> $locations
     */
    public function __construct(
        public string $appName,
        public array $kpis,
        public CronLockStatus $cronStatus,
        public string $cronHealthState,
        public ?array $updateBanner,
        public array $locations,
        public string $filterQuery,
        public string $filterStatus,
        public int $totalLocationCount,
        public int $totalDeviceCount,
    ) {
    }
}
