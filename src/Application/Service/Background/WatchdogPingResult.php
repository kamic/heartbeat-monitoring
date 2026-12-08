<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

/**
 * Ergebnis-Zusammenfassung eines `WatchdogService`-Aufrufs (T5.4).
 */
final readonly class WatchdogPingResult
{
    public function __construct(
        public bool $attempted,
        public bool $succeeded,
        public ?int $statusCode = null,
        public ?string $skippedReason = null,
        public ?string $errorMessage = null,
    ) {
    }
}
