<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Klassifizierung eines erkannten Komponenten-Updates oder Sicherheits-Advisories (ADR-14, T5.6).
 */
enum ComponentUpdateType: string
{
    case Security = 'security';
    case Major = 'major';
    case Minor = 'minor';
    case Patch = 'patch';
}
