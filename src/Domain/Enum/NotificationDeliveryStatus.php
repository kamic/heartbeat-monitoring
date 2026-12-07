<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Zustellstatus eines Eintrags im Benachrichtigungsprotokoll.
 */
enum NotificationDeliveryStatus: string
{
    case Sent = 'sent';
    case Failed = 'failed';
    case SuppressedQuiet = 'suppressed_quiet';
    case FallbackSent = 'fallback_sent';
}
