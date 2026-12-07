<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

use App\Application\Service\CreatedSession;
use App\Domain\Entity\User;

/**
 * Ergebnis eines erfolgreich abgeschlossenen Erst-Setups.
 *
 * `$rawCronToken` wird nur ein einziges Mal unmittelbar nach dem Setup angezeigt;
 * in der Datenbank liegt ausschließlich der SHA-256-Hash (ASVS V13.2.3).
 */
final readonly class SetupResult
{
    public function __construct(
        public User $adminUser,
        public string $rawCronToken,
        public CreatedSession $initialSession,
    ) {
    }
}
