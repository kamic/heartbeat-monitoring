<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use RuntimeException;

/**
 * Validierungsfehler bei Alarmierungskanälen (ASVS V2.2.1, V2.3.2).
 */
final class NotificationChannelValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Ungültige Kanal-Konfiguration.');
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
