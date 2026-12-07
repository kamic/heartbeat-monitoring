<?php

declare(strict_types=1);

namespace App\Application\Service\Account;

use RuntimeException;

/**
 * Validierungs- oder Geschäftsregel-Ausnahme in der Konto- und Benutzerverwaltung (T2.6).
 */
final class AccountValidationException extends RuntimeException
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
