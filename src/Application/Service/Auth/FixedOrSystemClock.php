<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

/**
 * Schlanke PSR-20-Clock-Implementierung (optional fixierbar für deterministische TOTP-Tests).
 */
final readonly class FixedOrSystemClock implements ClockInterface
{
    public function __construct(
        private ?DateTimeImmutable $fixedNow = null,
    ) {
    }

    public function now(): DateTimeImmutable
    {
        return ($this->fixedNow ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
