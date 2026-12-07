<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Atomarer DB-Mutex & Status-Speicher für den externen Cron-Endpunkt (`cron_locks`, ADR-11 / ASVS V2.3.4).
 */
#[ORM\Entity]
#[ORM\Table(name: 'cron_locks')]
class CronLock
{
    #[ORM\Id]
    #[ORM\Column(name: 'lock_name', type: Types::STRING, length: 64)]
    private string $lockName;

    #[ORM\Column(name: 'locked_until', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lockedUntil = null;

    #[ORM\Column(name: 'last_run_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastRunAt = null;

    #[ORM\Column(name: 'last_status', type: Types::STRING, length: 32, nullable: true)]
    private ?string $lastStatus = null;

    #[ORM\Column(name: 'last_duration_ms', type: Types::INTEGER, nullable: true)]
    private ?int $lastDurationMs = null;

    #[ORM\Column(name: 'meta_json', type: Types::TEXT, nullable: true)]
    private ?string $metaJson = null;

    public function __construct(string $lockName)
    {
        $this->lockName = $lockName;
    }

    public function getLockName(): string
    {
        return $this->lockName;
    }

    public function getLockedUntil(): ?DateTimeImmutable
    {
        return $this->lockedUntil;
    }

    public function setLockedUntil(?DateTimeImmutable $lockedUntil): void
    {
        $this->lockedUntil = $lockedUntil;
    }

    public function getLastRunAt(): ?DateTimeImmutable
    {
        return $this->lastRunAt;
    }

    public function getLastStatus(): ?string
    {
        return $this->lastStatus;
    }

    public function getLastDurationMs(): ?int
    {
        return $this->lastDurationMs;
    }

    public function getMetaJson(): ?string
    {
        return $this->metaJson;
    }

    public function recordRun(
        DateTimeImmutable $ranAt,
        string $status,
        int $durationMs,
        ?string $metaJson = null,
    ): void {
        $this->lastRunAt = $ranAt;
        $this->lastStatus = $status;
        $this->lastDurationMs = $durationMs;
        $this->metaJson = $metaJson;
    }
}
