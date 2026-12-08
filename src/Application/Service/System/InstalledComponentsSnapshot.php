<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Momentaufnahme der lokal laufenden PHP-Version und aller installierten Composer-Pakete (ADR-14, T5.6).
 */
final readonly class InstalledComponentsSnapshot
{
    /**
     * @param list<InstalledComponent> $composerPackages
     */
    public function __construct(
        public string $phpVersion,
        public array $composerPackages,
    ) {
    }
}
