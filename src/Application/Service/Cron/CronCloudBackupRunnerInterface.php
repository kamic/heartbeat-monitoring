<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

use DateTimeImmutable;

/**
 * Erweiterungspunkt für geplante Multi-Cloud-Backups im `/cron/run`-Lauf (E-017).
 */
interface CronCloudBackupRunnerInterface
{
    public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 6): CronCloudBackupSummary;
}
