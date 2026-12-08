<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use RuntimeException;
use Throwable;

/**
 * Ausnahmefehler bei fehlgeschlagener Zustellung über einen Alarmierungskanal (T5.1).
 *
 * Darf niemals Klartext-Tokens, Passwörter oder vollständige Webhook-URLs enthalten (ASVS V16.2.5).
 */
final class NotificationDeliveryException extends RuntimeException
{
    public function __construct(string $message, ?Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }
}
