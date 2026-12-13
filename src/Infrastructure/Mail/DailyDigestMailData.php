<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use App\Application\Service\System\FormattedTimestamp;

/**
 * Strukturierte Nutzdaten für den Täglichen Statusbericht (HTML + Klartext, E-010).
 */
final readonly class DailyDigestMailData
{
    /**
     * @param array{up: int, warning: int, down: int, paused: int, new: int} $counts
     * @param list<array{
     *     status: string,
     *     status_label: string,
     *     location_name: string,
     *     device_name: string,
     *     placement: ?string,
     *     last_ping_local: string,
     *     last_ping_utc: ?string
     * }> $problemDevices
     * @param list<array{
     *     name: string,
     *     up: int,
     *     warning: int,
     *     down: int,
     *     paused: int,
     *     new: int
     * }> $locations
     */
    public function __construct(
        public string $appName,
        public FormattedTimestamp $timestamp,
        public int $totalDevices,
        public array $counts,
        public array $problemDevices,
        public array $locations,
        public ?string $adminUpdateSection = null,
    ) {
    }
}
