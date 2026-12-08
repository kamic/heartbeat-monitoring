<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Zeiteinheiten für das einfache Intervall-Schema (Minuten, Stunden, Tage, Wochen).
 */
enum SimpleIntervalUnit: string
{
    case Minutes = 'minutes';
    case Hours = 'hours';
    case Days = 'days';
    case Weeks = 'weeks';

    public function secondsPerUnit(): int
    {
        return match ($this) {
            self::Minutes => 60,
            self::Hours => 3600,
            self::Days => 86400,
            self::Weeks => 604800,
        };
    }

    public function labelGerman(bool $plural = true): string
    {
        return match ($this) {
            self::Minutes => $plural ? 'Minuten' : 'Minute',
            self::Hours => $plural ? 'Stunden' : 'Stunde',
            self::Days => $plural ? 'Tage' : 'Tag',
            self::Weeks => $plural ? 'Wochen' : 'Woche',
        };
    }
}
