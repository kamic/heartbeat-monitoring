<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Typ einer überwachten Software-Komponente für den In-App-Update-Check (ADR-14, T5.6).
 */
enum ComponentType: string
{
    case Php = 'php';
    case Composer = 'composer';
}
