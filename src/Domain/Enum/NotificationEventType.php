<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Ereignistyp einer ausgelösten Benachrichtigung.
 */
enum NotificationEventType: string
{
    case Down = 'down';
    case Warning = 'warning';
    case Up = 'up';
    case Reminder = 'reminder';
    case Digest = 'digest';
    case Test = 'test';
}
