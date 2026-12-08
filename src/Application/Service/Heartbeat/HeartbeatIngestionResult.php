<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use App\Application\Service\Filter\PingFilterResult;
use App\Application\Service\Metric\MetricEvaluationResult;
use App\Domain\Entity\Device;
use App\Domain\Entity\Ping;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\PingSignalType;

/**
 * Vollständiges Ergebnis der zentralen `HeartbeatIngestionService`-Pipeline (T4.1).
 */
final readonly class HeartbeatIngestionResult
{
    public function __construct(
        public Ping $ping,
        public Device $device,
        public PingSignalType $effectiveSignal,
        public PingFilterResult $filterResult,
        public MetricEvaluationResult $metricEvaluation,
        public DeviceStatus $previousStatus,
        public DeviceStatus $newStatus,
        public ?HeartbeatStatusTransitionEvent $transitionEvent,
        public bool $bodyTruncated,
        public int $metricsStoredCount,
    ) {
    }

    public function isRecovery(): bool
    {
        return $this->transitionEvent !== null && $this->transitionEvent->isRecovery;
    }
}
