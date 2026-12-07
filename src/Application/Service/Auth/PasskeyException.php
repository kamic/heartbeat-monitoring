<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use RuntimeException;

/**
 * Ausnahme für fehlgeschlagene Passkey-/WebAuthn-Zeremonien oder Schutzregeln (z. B. letzter MFA-Faktor).
 */
final class PasskeyException extends RuntimeException
{
}
