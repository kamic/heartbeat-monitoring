<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Schweregrad eines erkannten Komponenten-Updates oder Sicherheits-Advisories (ADR-14, T5.6).
 */
enum ComponentUpdateSeverity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case Info = 'info';

    public function priorityWeight(): int
    {
        return match ($this) {
            self::Critical => 5,
            self::High => 4,
            self::Medium => 3,
            self::Low => 2,
            self::Info => 1,
        };
    }
}
