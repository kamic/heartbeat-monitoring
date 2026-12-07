<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Schweregrad eines ausgelösten Metrik-Alarms.
 */
enum AlertSeverity: string
{
    case Warning = 'warning';
    case Down = 'down';
}
