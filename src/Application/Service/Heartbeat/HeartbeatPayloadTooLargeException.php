<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use RuntimeException;

/**
 * Wird ausgelöst, wenn ein Ping-Body das konfigurierte Größenlimit überschreitet und strikt abgelehnt wird (HTTP 413).
 */
final class HeartbeatPayloadTooLargeException extends RuntimeException
{
    public function __construct(
        private readonly int $maxBytes,
        string $message = 'Payload Too Large',
    ) {
        parent::__construct($message, 413);
    }

    public function getMaxBytes(): int
    {
        return $this->maxBytes;
    }
}
