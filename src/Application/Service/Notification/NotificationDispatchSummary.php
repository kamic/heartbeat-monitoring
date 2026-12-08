<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

/**
 * Aggregierte Zustellstatistik eines `NotificationDispatcher`-Laufs (T5.1).
 */
final readonly class NotificationDispatchSummary
{
    public function __construct(
        public int $sentCount = 0,
        public int $fallbackSentCount = 0,
        public int $suppressedQuietCount = 0,
        public int $failedCount = 0,
        public int $skippedCount = 0,
    ) {
    }

    public function totalDelivered(): int
    {
        return $this->sentCount + $this->fallbackSentCount;
    }
}
