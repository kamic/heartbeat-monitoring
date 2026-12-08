<?php

declare(strict_types=1);

namespace App\Application\Service\Schedule;

use RuntimeException;

/**
 * Validierungsfehler bei Zeitplan-, Intervall-, Grace-Time- oder Cron-Angaben (ASVS V2.2.1 / V2.2.3).
 */
final class ScheduleValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Ungültige Zeitplan-Konfiguration.');
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
