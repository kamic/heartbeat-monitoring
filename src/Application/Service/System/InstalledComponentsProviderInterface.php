<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Liefert die lokal installierten Software-Komponenten (PHP-Laufzeit & Composer-Pakete) ohne Shell-Aufrufe (ADR-14).
 */
interface InstalledComponentsProviderInterface
{
    public function collect(): InstalledComponentsSnapshot;
}
