<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Vergleichsoperatoren für Metrik-Schwellwertregeln (ADR-09).
 */
enum MetricOperator: string
{
    case GreaterThan = '>';
    case GreaterThanOrEqual = '>=';
    case LessThan = '<';
    case LessThanOrEqual = '<=';
    case Equal = '==';
    case NotEqual = '!=';
    case Contains = 'contains';
    case NotContains = 'not_contains';
}
