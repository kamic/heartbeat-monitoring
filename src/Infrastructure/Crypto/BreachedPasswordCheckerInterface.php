<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

/**
 * Schnittstelle für optionale Online-Prüfungen gegen kompromittierte Passwörter
 * (z. B. HaveIBeenPwned k-Anonymity API, OWASP ASVS 5.0.0 V6.2.12).
 */
interface BreachedPasswordCheckerInterface
{
    /**
     * Gibt true zurück, wenn das Passwort nachweislich in bekannten Datenlecks vorkommt.
     */
    public function isBreached(string $password): bool;
}
