<?php

declare(strict_types=1);

namespace App\Application\Service\Location;

use RuntimeException;

/**
 * Wird ausgelöst, wenn ein angeforderter Standort nicht existiert.
 */
final class LocationNotFoundException extends RuntimeException
{
    public function __construct(string $message = 'Standort wurde nicht gefunden.')
    {
        parent::__construct($message);
    }
}
