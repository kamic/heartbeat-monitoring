<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

use DateTimeImmutable;

/**
 * Unveränderliche Status-Momentaufnahme eines Cron-Locks aus `cron_locks` (für Dashboard-Indikator & Diagnose).
 */
final readonly class CronLockStatus
{
    /**
     * @param array<string, mixed> $meta
     */
    public function __construct(
        public string $lockName,
        public bool $isCurrentlyLocked,
        public ?DateTimeImmutable $lockedUntil,
        public ?DateTimeImmutable $lastRunAt,
        public ?string $lastStatus,
        public ?int $lastDurationMs,
        public array $meta,
        public bool $isHealthy,
    ) {
    }
}
