<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use App\Application\Service\Metric\MetricRuleMatch;
use App\Domain\Entity\Device;
use App\Domain\Entity\Ping;
use App\Domain\Enum\DeviceStatus;
use DateTimeImmutable;

/**
 * Domänen-Ereignis für einen Status-Übergang eines Geräts (inkl. Recovery-Event `DOWN→UP`, T4.1 / T5.1).
 */
final readonly class HeartbeatStatusTransitionEvent
{
    public const string REASON_PING_RECOVERY = 'ping_recovery';
    public const string REASON_PING_FAIL = 'ping_fail';
    public const string REASON_METRIC_WARNING = 'metric_warning';
    public const string REASON_METRIC_DOWN = 'metric_down';

    /**
     * @param list<MetricRuleMatch> $metricMatches
     */
    public function __construct(
        public Device $device,
        public Ping $ping,
        public DeviceStatus $previousStatus,
        public DeviceStatus $newStatus,
        public string $reason,
        public bool $isRecovery,
        public array $metricMatches,
        public DateTimeImmutable $occurredAt,
    ) {
    }

    public function isFailure(): bool
    {
        return $this->newStatus === DeviceStatus::Down;
    }

    public function isWarning(): bool
    {
        return $this->newStatus === DeviceStatus::Warning;
    }
}
