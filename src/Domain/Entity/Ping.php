<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Protokollierter Heartbeat-Eingang (`pings`, ADR-07).
 */
#[ORM\Entity]
#[ORM\Table(name: 'pings')]
#[ORM\Index(name: 'idx_pings_device', columns: ['device_id'])]
#[ORM\Index(name: 'idx_pings_device_received', columns: ['device_id', 'received_at'])]
#[ORM\Index(name: 'idx_pings_received_at', columns: ['received_at'])]
#[ORM\Index(name: 'idx_pings_device_run_id', columns: ['device_id', 'run_id'])]
class Ping
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: Device::class)]
    #[ORM\JoinColumn(name: 'device_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private Device $device;

    #[ORM\Column(name: 'adapter', type: Types::STRING, length: 24, enumType: HeartbeatAdapterType::class)]
    private HeartbeatAdapterType $adapter;

    #[ORM\Column(name: 'signal_type', type: Types::STRING, length: 16, enumType: PingSignalType::class)]
    private PingSignalType $signalType;

    #[ORM\Column(name: 'exit_code', type: Types::INTEGER, nullable: true)]
    private ?int $exitCode;

    #[ORM\Column(name: 'duration_ms', type: Types::INTEGER, nullable: true)]
    private ?int $durationMs;

    #[ORM\Column(name: 'remote_ip', type: Types::STRING, length: 45, nullable: true)]
    private ?string $remoteIp;

    #[ORM\Column(name: 'user_agent', type: Types::STRING, length: 255, nullable: true)]
    private ?string $userAgent;

    #[ORM\Column(name: 'body_excerpt', type: Types::TEXT, nullable: true)]
    private ?string $bodyExcerpt;

    #[ORM\Column(name: 'metrics_json', type: Types::TEXT, nullable: true)]
    private ?string $metricsJson;

    #[ORM\Column(name: 'run_id', type: Types::STRING, length: 64, nullable: true)]
    private ?string $runId;

    #[ORM\Column(name: 'received_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $receivedAt;

    public function __construct(
        Device $device,
        HeartbeatAdapterType $adapter,
        PingSignalType $signalType,
        ?int $exitCode = null,
        ?int $durationMs = null,
        ?string $remoteIp = null,
        ?string $userAgent = null,
        ?string $bodyExcerpt = null,
        ?string $metricsJson = null,
        ?string $runId = null,
        ?DateTimeImmutable $receivedAt = null,
    ) {
        $this->device = $device;
        $this->adapter = $adapter;
        $this->signalType = $signalType;
        $this->exitCode = $exitCode;
        $this->durationMs = $durationMs;
        $this->remoteIp = $remoteIp;
        $this->userAgent = $userAgent;
        $this->bodyExcerpt = $bodyExcerpt;
        $this->metricsJson = $metricsJson;
        $this->runId = $runId;
        $this->receivedAt = $receivedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getDevice(): Device
    {
        return $this->device;
    }

    public function getAdapter(): HeartbeatAdapterType
    {
        return $this->adapter;
    }

    public function getSignalType(): PingSignalType
    {
        return $this->signalType;
    }

    public function getExitCode(): ?int
    {
        return $this->exitCode;
    }

    public function getDurationMs(): ?int
    {
        return $this->durationMs;
    }

    public function getRemoteIp(): ?string
    {
        return $this->remoteIp;
    }

    public function getUserAgent(): ?string
    {
        return $this->userAgent;
    }

    public function getBodyExcerpt(): ?string
    {
        return $this->bodyExcerpt;
    }

    public function getMetricsJson(): ?string
    {
        return $this->metricsJson;
    }

    public function getRunId(): ?string
    {
        return $this->runId;
    }

    public function getReceivedAt(): DateTimeImmutable
    {
        return $this->receivedAt;
    }
}
