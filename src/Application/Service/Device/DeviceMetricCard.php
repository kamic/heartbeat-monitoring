<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use DateTimeImmutable;

/**
 * Formatierte aktuelle Metrik-Karte auf der Geräte-Detailseite (T6.3).
 */
final readonly class DeviceMetricCard
{
    public function __construct(
        public string $key,
        public string $displayValue,
        public ?string $unit,
        public bool $isNumeric,
        public ?DateTimeImmutable $recordedAt,
    ) {
    }
}
