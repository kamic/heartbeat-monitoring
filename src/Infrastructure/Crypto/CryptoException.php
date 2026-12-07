<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

use RuntimeException;

/**
 * Ausnahme für fehlgeschlagene kryptografische Operationen.
 *
 * Darf niemals Schlüsselmaterial, Klartext oder interne Padding-Details enthalten
 * (OWASP ASVS 5.0.0 V11.2.5 / V16.5.1).
 */
final class CryptoException extends RuntimeException
{
}
