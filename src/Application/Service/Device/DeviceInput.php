<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Application\Service\Schedule\ScheduleService;
use App\Domain\Enum\ScheduleType;

/**
 * Typsicheres Eingabe-DTO für Anlage und Aktualisierung eines überwachten Geräts (T3.3).
 */
final readonly class DeviceInput
{
    /**
     * @param array<string, mixed>|null $filterRules
     */
    public function __construct(
        public int $locationId,
        public string $name,
        public ?string $placement = null,
        public ?string $slug = null,
        public ?string $description = null,
        public ScheduleType $scheduleType = ScheduleType::Simple,
        public ?int $intervalSeconds = 3600,
        public ?string $cronExpression = null,
        public string $cronTimezone = ScheduleService::DEFAULT_TIMEZONE,
        public int $graceSeconds = 300,
        public ?array $filterRules = null,
    ) {
    }
}
