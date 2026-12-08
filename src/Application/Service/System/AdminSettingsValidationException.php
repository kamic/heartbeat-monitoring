<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use RuntimeException;

/**
 * Validierungs-Exception für administrative Systemeinstellungen (T6.5).
 */
final class AdminSettingsValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Die Systemeinstellungen enthalten ungültige Angaben.');
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
