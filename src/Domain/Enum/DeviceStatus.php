<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Aktueller Überwachungsstatus eines Geräts.
 */
enum DeviceStatus: string
{
    case New = 'new';
    case Up = 'up';
    case Started = 'started';
    case Warning = 'warning';
    case Down = 'down';
    case Paused = 'paused';
}
