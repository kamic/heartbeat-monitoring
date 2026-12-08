<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

use App\Domain\Enum\DeviceStatus;
use DateTimeImmutable;

/**
 * BOPLA-sichere Standort-Karte für das Übersichts-Dashboard (T6.2).
 *
 * Enthält bewusst keinen `ping_key` (ASVS V8.2.3).
 */
final readonly class DashboardLocationCard
{
    /**
     * @param array{total: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $counts
     * @param list<DashboardDeviceSummary> $devices
     */
    public function __construct(
        public int $id,
        public string $name,
        public bool $isPaused,
        public bool $isEffectivelyPaused,
        public ?DateTimeImmutable $pausedUntil,
        public DeviceStatus $overallStatus,
        public array $counts,
        public array $devices,
    ) {
    }
}
