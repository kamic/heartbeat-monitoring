<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use RuntimeException;
use Throwable;

/**
 * Ausnahmefehler für IMAP-Verbindungs-, TLS-, Protokoll- oder Timeout-Probleme (T4.6).
 *
 * Enthält niemals Zugangsdaten (ASVS V16.2.5 / V16.5.2).
 */
final class ImapClientException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly bool $isTimeout = false,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }
}
