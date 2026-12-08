<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use RuntimeException;

/**
 * Wird ausgelöst, wenn ein angeforderter Alarmierungskanal nicht existiert.
 */
final class NotificationChannelNotFoundException extends RuntimeException
{
    public function __construct(string $message = 'Alarmierungskanal wurde nicht gefunden.')
    {
        parent::__construct($message);
    }
}
