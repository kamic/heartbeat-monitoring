<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use RuntimeException;

/**
 * Validierungsfehler bei Geräte-Operationen (ASVS V2.2.1–V2.2.3).
 */
final class DeviceValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
    ) {
        parent::__construct($errors[0] ?? 'Ungültige Gerätedaten.');
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
