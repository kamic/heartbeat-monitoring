<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use RuntimeException;

/**
 * Validierungsfehler bei eingehenden Heartbeat-Daten (z. B. >50 Metriken oder ungültige Schlüssel, HTTP 400).
 */
final class HeartbeatValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Ungültige Heartbeat-Daten.', 400);
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
