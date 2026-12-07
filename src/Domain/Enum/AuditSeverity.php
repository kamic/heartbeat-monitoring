<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Schweregrad eines Sicherheits-Audit-Ereignisses (OWASP ASVS V16.2).
 */
enum AuditSeverity: string
{
    case Info = 'info';
    case Warning = 'warning';
    case Critical = 'critical';
}
