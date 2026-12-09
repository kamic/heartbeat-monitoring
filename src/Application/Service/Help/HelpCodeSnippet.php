<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

/**
 * Kopierbarer Code- oder Konfigurations-Schnipsel für die Hilfeseiten (T6.6).
 */
final readonly class HelpCodeSnippet
{
    public function __construct(
        public string $id,
        public string $title,
        public string $language,
        public string $description,
        public string $code,
    ) {
    }
}
