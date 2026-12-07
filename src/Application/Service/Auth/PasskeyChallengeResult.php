<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

/**
 * Ergebnis einer gestarteten WebAuthn-Zeremonie (JSON-Optionen für Browser + verschlüsseltes Challenge-Cookie).
 */
final readonly class PasskeyChallengeResult
{
    public function __construct(
        public string $optionsJson,
        public string $encryptedChallengeCookie,
    ) {
    }
}
