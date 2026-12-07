<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Benutzerrollen gemäß ADR-04 / OWASP ASVS V8.1.1.
 */
enum UserRole: string
{
    case Admin = 'admin';
    case Viewer = 'viewer';
}
