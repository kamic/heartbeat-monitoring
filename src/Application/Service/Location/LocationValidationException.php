<?php

declare(strict_types=1);

namespace App\Application\Service\Location;

use RuntimeException;

/**
 * Validierungsfehler bei Standort-Operationen (ASVS V2.2.1 / V2.2.2).
 */
final class LocationValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Ungültige Standortdaten.');
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
