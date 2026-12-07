<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Zeitplan-Modus eines überwachten Geräts (einfaches Intervall oder Cron-Expression).
 */
enum ScheduleType: string
{
    case Simple = 'simple';
    case Cron = 'cron';
}
