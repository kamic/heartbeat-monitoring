<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Standort-Entity (`locations`) mit bewusster Datenminimierung (nur Name)
 * und eindeutigem 128+-Bit `ping_key` für Slug-Heartbeats (ADR-08).
 */
#[ORM\Entity]
#[ORM\Table(name: 'locations')]
#[ORM\UniqueConstraint(name: 'uniq_locations_ping_key', columns: ['ping_key'])]
class Location
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'name', type: Types::STRING, length: 80)]
    private string $name;

    #[ORM\Column(name: 'ping_key', type: Types::STRING, length: 64)]
    private string $pingKey;

    #[ORM\Column(name: 'is_paused', type: Types::BOOLEAN)]
    private bool $isPaused = false;

    #[ORM\Column(name: 'paused_until', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $pausedUntil = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    public function __construct(
        string $name,
        string $pingKey,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->name = $name;
        $this->pingKey = $pingKey;
        $this->createdAt = $timestamp;
        $this->updatedAt = $timestamp;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function setName(string $name, ?DateTimeImmutable $now = null): void
    {
        $this->name = $name;
        $this->updatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getPingKey(): string
    {
        return $this->pingKey;
    }

    public function rotatePingKey(string $newPingKey, ?DateTimeImmutable $now = null): void
    {
        $this->pingKey = $newPingKey;
        $this->updatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function isPaused(): bool
    {
        return $this->isPaused;
    }

    public function getPausedUntil(): ?DateTimeImmutable
    {
        return $this->pausedUntil;
    }

    public function setPause(bool $paused, ?DateTimeImmutable $pausedUntil = null, ?DateTimeImmutable $now = null): void
    {
        $this->isPaused = $paused;
        $this->pausedUntil = $paused ? $pausedUntil : null;
        $this->updatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getUpdatedAt(): DateTimeImmutable
    {
        return $this->updatedAt;
    }
}
