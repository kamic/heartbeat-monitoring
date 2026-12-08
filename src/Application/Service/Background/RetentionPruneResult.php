<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

/**
 * Ergebnis-Zusammenfassung eines `RetentionService`-Pruning-Durchlaufs (T5.4).
 */
final readonly class RetentionPruneResult
{
    public function __construct(
        public bool $executed,
        public int $deletedPings = 0,
        public int $deletedMetrics = 0,
        public int $deletedNotificationLogs = 0,
        public int $deletedAuditLogs = 0,
        public int $deletedRateLimits = 0,
        public int $deletedSessions = 0,
        public ?string $skippedReason = null,
    ) {
    }

    public function getTotalDeleted(): int
    {
        return $this->deletedPings
            + $this->deletedMetrics
            + $this->deletedNotificationLogs
            + $this->deletedAuditLogs
            + $this->deletedRateLimits
            + $this->deletedSessions;
    }
}
