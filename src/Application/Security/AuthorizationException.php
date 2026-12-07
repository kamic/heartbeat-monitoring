<?php

declare(strict_types=1);

namespace App\Application\Security;

use RuntimeException;

/**
 * Ausnahme bei fehlender fachlicher oder objektbezogener Berechtigung (HTTP 403, ASVS V8.2 / V8.3).
 */
final class AuthorizationException extends RuntimeException
{
}
