<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * DB-gestützter Rate-Limit-Bucket (`rate_limits`, OWASP ASVS V2.4.1 / V6.1.1).
 */
#[ORM\Entity]
#[ORM\Table(name: 'rate_limits')]
#[ORM\UniqueConstraint(name: 'uniq_rate_limits_bucket_key', columns: ['bucket_key'])]
#[ORM\Index(name: 'idx_rate_limits_locked_until', columns: ['locked_until'])]
class RateLimit
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'bucket_key', type: Types::STRING, length: 128)]
    private string $bucketKey;

    #[ORM\Column(name: 'attempts', type: Types::INTEGER)]
    private int $attempts;

    #[ORM\Column(name: 'window_start', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $windowStart;

    #[ORM\Column(name: 'locked_until', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lockedUntil;

    public function __construct(
        string $bucketKey,
        int $attempts = 0,
        ?DateTimeImmutable $windowStart = null,
        ?DateTimeImmutable $lockedUntil = null,
    ) {
        $this->bucketKey = $bucketKey;
        $this->attempts = $attempts;
        $this->windowStart = $windowStart ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->lockedUntil = $lockedUntil;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getBucketKey(): string
    {
        return $this->bucketKey;
    }

    public function getAttempts(): int
    {
        return $this->attempts;
    }

    public function setAttempts(int $attempts): void
    {
        $this->attempts = $attempts;
    }

    public function getWindowStart(): DateTimeImmutable
    {
        return $this->windowStart;
    }

    public function setWindowStart(DateTimeImmutable $windowStart): void
    {
        $this->windowStart = $windowStart;
    }

    public function getLockedUntil(): ?DateTimeImmutable
    {
        return $this->lockedUntil;
    }

    public function setLockedUntil(?DateTimeImmutable $lockedUntil): void
    {
        $this->lockedUntil = $lockedUntil;
    }
}
