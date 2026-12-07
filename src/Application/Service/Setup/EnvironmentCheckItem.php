<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

/**
 * Einzelner Prüfpunkt der Umgebungsdiagnose im Erst-Setup-Assistenten (T2.3).
 */
final readonly class EnvironmentCheckItem
{
    public function __construct(
        public string $id,
        public string $label,
        public bool $passed,
        public string $details,
        public bool $required = true,
    ) {
    }
}
