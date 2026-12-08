<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use DateTimeImmutable;

/**
 * Einzelner Eintrag in der Ping-/Event-Historie eines Geräts (T6.3).
 */
final readonly class DevicePingHistoryItem
{
    public function __construct(
        public int $id,
        public HeartbeatAdapterType $adapter,
        public string $adapterLabel,
        public PingSignalType $signalType,
        public string $signalLabel,
        public string $signalBadgeClass,
        public ?int $exitCode,
        public ?int $durationMs,
        public ?string $runId,
        public ?string $bodyExcerpt,
        public int $metricCount,
        public ?string $remoteIp,
        public DateTimeImmutable $receivedAt,
    ) {
    }
}
