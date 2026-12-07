<?php

declare(strict_types=1);

namespace App\Application\Service;

use App\Domain\Entity\UserSession;

/**
 * Ergebnis einer neu erzeugten oder regenerierten Benutzersitzung.
 *
 * `$rawSessionToken` wird ausschließlich zum Setzen des `HttpOnly`-Cookies verwendet
 * und niemals im Klartext in der Datenbank gespeichert oder geloggt (ASVS V3.3.4 / V7.2.3).
 */
final readonly class CreatedSession
{
    public function __construct(
        public UserSession $session,
        public string $rawSessionToken,
    ) {
    }
}
