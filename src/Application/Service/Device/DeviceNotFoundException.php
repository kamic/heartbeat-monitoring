<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use RuntimeException;

/**
 * Wird ausgelöst, wenn ein angefordertes Gerät nicht existiert.
 */
final class DeviceNotFoundException extends RuntimeException
{
    public function __construct(string $message = 'Gerät wurde nicht gefunden.')
    {
        parent::__construct($message);
    }
}
