<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

use RuntimeException;

/**
 * Validierungsfehler bei der Eingabe oder Umgebungsprüfung im Erst-Setup.
 */
final class SetupValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct(implode(' ', $errors));
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
