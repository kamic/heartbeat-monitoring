<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Einzelnes lokal installiertes Composer-Paket (ADR-14, T5.6).
 */
final readonly class InstalledComponent
{
    public function __construct(
        public string $name,
        public string $version,
        public bool $isDirect,
    ) {
    }
}
