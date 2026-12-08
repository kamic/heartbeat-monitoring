<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use RuntimeException;

/**
 * Wird ausgelöst, wenn der manuelle Admin-Button „Jetzt prüfen“ das Rate-Limit überschreitet (HTTP 429, ASVS V2.4.1).
 */
final class UpdateCheckRateLimitedException extends RuntimeException
{
    public function __construct(
        public readonly int $retryAfterSeconds,
        string $message = 'Zu viele manuelle Update-Prüfungen. Bitte warten Sie einen Moment.',
    ) {
        parent::__construct($message);
    }
}
