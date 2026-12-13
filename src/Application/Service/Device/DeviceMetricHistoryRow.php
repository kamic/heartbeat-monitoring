<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use DateTimeImmutable;

/**
 * Einzelner Messpunkt in der filterbaren Metrik-Verlaufstabelle (`/devices/{id}/metrics`, E-013).
 */
final readonly class DeviceMetricHistoryRow
{
    public function __construct(
        public int $id,
        public DateTimeImmutable $recordedAt,
        public string $metricKey,
        public string $displayValue,
        public ?string $unit,
        public bool $isNumeric,
    ) {
    }
}
