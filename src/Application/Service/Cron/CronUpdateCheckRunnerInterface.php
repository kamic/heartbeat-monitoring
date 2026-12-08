<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

use DateTimeImmutable;

/**
 * Erweiterungspunkt für die optionale 1× tägliche Komponenten- & CVE-Prüfung im `/cron/run`-Lauf (ADR-14, T5.6).
 */
interface CronUpdateCheckRunnerInterface
{
    /**
     * Führt die Update-/CVE-Prüfung höchstens 1× täglich innerhalb des angegebenen Zeitbudgets aus.
     */
    public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary;
}
