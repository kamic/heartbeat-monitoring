<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

use RuntimeException;

/**
 * Ausnahme für blockierte oder fehlgeschlagene ausgehende HTTP-Anfragen (SSRF, TLS, Redirect, Timeout).
 */
final class SafeHttpException extends RuntimeException
{
}
