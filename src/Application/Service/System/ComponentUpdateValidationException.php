<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use RuntimeException;

/**
 * Validierungsfehler bei der Admin-Verwaltung von System-Updates & Einstellungen (T5.6).
 */
final class ComponentUpdateValidationException extends RuntimeException
{
    /**
     * @param array<string, string> $errors
     */
    public function __construct(
        private readonly array $errors,
        string $message = 'Ungültige Eingaben für System-Updates.',
    ) {
        parent::__construct($message);
    }

    /**
     * @return array<string, string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
