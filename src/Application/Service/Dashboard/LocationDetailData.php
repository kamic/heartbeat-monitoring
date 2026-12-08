<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

use App\Domain\Entity\Location;
use DateTimeImmutable;

/**
 * Datenmodell für die Standort-Detailseite (`/locations/{id}`, T6.2).
 *
 * `pingKey` und `pingExampleBaseUrl` werden streng ausschließlich für `Admin` gefüllt
 * und bleiben für `Viewer` garantiert `null` (ASVS V8.2.3 / V13.4.5).
 */
final readonly class LocationDetailData
{
    /**
     * @param array{total: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $counts
     * @param list<DashboardDeviceSummary> $devices
     */
    public function __construct(
        public string $appName,
        public Location $location,
        public bool $isEffectivelyPaused,
        public ?DateTimeImmutable $pausedUntil,
        public ?string $pingKey,
        public ?string $pingExampleBaseUrl,
        public array $counts,
        public array $devices,
        public string $filterQuery,
        public string $filterStatus,
        public int $totalDeviceCount,
    ) {
    }
}
