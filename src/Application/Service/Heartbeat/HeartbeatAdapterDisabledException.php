<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use RuntimeException;

/**
 * Wird ausgelöst, wenn ein Heartbeat über einen deaktivierten Endpunkt eingeht (HTTP 404, ASVS V13.4.5).
 */
final class HeartbeatAdapterDisabledException extends RuntimeException
{
    public function __construct(string $message = 'Not Found')
    {
        parent::__construct($message, 404);
    }
}
