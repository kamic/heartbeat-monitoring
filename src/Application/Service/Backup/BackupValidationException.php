<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use RuntimeException;

/**
 * Validierungsfehler bei Backup-Export oder -Restore mit benutzerfreundlicher Fehlerliste.
 */
final class BackupValidationException extends RuntimeException
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        private readonly array $errors,
        string $message = 'Backup- oder Restore-Anfrage konnte nicht validiert werden.',
    ) {
        parent::__construct($errors[0] ?? $message);
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }
}
