<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use App\Application\Service\Metric\MetricValue;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use DateTimeImmutable;

/**
 * Normalisierte Eingabedaten eines eingehenden Heartbeat-Pings für `HeartbeatIngestionService` (T4.1).
 */
final readonly class HeartbeatPayload
{
    /**
     * @param list<MetricValue> $metrics
     */
    public function __construct(
        public HeartbeatAdapterType $adapter,
        public PingSignalType $signal = PingSignalType::Success,
        public ?int $exitCode = null,
        public ?int $durationMs = null,
        public ?string $remoteIp = null,
        public ?string $userAgent = null,
        public ?string $httpMethod = null,
        public ?string $subject = null,
        public ?string $rawBody = null,
        public ?string $senderEmail = null,
        public bool $isEmail = false,
        public ?string $runId = null,
        public array $metrics = [],
        public bool $rejectOversizedBody = false,
        public ?DateTimeImmutable $receivedAt = null,
    ) {
    }
}
