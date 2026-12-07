<?php

declare(strict_types=1);

namespace App\Application\Service;

use DateTimeImmutable;

/**
 * Unveränderliches Ergebnis einer Rate-Limit-Prüfung (ASVS V2.4.1 / V6.1.1).
 */
final readonly class RateLimitResult
{
    public function __construct(
        public bool $allowed,
        public int $attempts,
        public ?int $remaining,
        public int $retryAfterSeconds,
        public ?DateTimeImmutable $lockedUntil,
    ) {
    }
}
