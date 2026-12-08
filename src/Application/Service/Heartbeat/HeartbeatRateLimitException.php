<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use RuntimeException;

/**
 * Wird ausgelöst, wenn das Geräte-Rate-Limit überschritten wurde (HTTP 429 + Retry-After, ASVS V2.4.1).
 */
final class HeartbeatRateLimitException extends RuntimeException
{
    public function __construct(
        private readonly int $retryAfterSeconds,
        string $message = 'Too Many Requests',
    ) {
        parent::__construct($message, 429);
    }

    public function getRetryAfterSeconds(): int
    {
        return $this->retryAfterSeconds;
    }
}
