<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Serverseitige gehärtete Benutzersitzung (`user_sessions`, ASVS V7.2–V7.5).
 *
 * Der Primärschlüssel `id` speichert ausschließlich den SHA-256-Hash (64 Hex-Zeichen)
 * der 256-Bit-CSPRNG-Session-ID, niemals das Klartext-Cookie-Token.
 */
#[ORM\Entity]
#[ORM\Table(name: 'user_sessions')]
#[ORM\Index(name: 'idx_user_sessions_user', columns: ['user_id'])]
#[ORM\Index(name: 'idx_user_sessions_user_revoked', columns: ['user_id', 'revoked_at'])]
#[ORM\Index(name: 'idx_user_sessions_expires_at', columns: ['expires_at'])]
class UserSession
{
    #[ORM\Id]
    #[ORM\Column(name: 'id', type: Types::STRING, length: 64)]
    private string $id;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    #[ORM\Column(name: 'ip_hash', type: Types::STRING, length: 64)]
    private string $ipHash;

    #[ORM\Column(name: 'user_agent', type: Types::STRING, length: 255)]
    private string $userAgent;

    #[ORM\Column(name: 'csrf_token', type: Types::STRING, length: 64)]
    private string $csrfToken;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'last_activity_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $lastActivityAt;

    #[ORM\Column(name: 'expires_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'reauthenticated_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $reauthenticatedAt;

    #[ORM\Column(name: 'revoked_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $revokedAt = null;

    public function __construct(
        string $sessionIdHash,
        User $user,
        string $ipHash,
        string $userAgent,
        string $csrfToken,
        DateTimeImmutable $expiresAt,
        ?DateTimeImmutable $now = null,
        bool $reauthenticated = true,
    ) {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->id = $sessionIdHash;
        $this->user = $user;
        $this->ipHash = $ipHash;
        $this->userAgent = $userAgent;
        $this->csrfToken = $csrfToken;
        $this->createdAt = $timestamp;
        $this->lastActivityAt = $timestamp;
        $this->expiresAt = $expiresAt;
        $this->reauthenticatedAt = $reauthenticated ? $timestamp : null;
    }

    public function getId(): string
    {
        return $this->id;
    }

    public function getUser(): User
    {
        return $this->user;
    }

    public function getIpHash(): string
    {
        return $this->ipHash;
    }

    public function getUserAgent(): string
    {
        return $this->userAgent;
    }

    public function getCsrfToken(): string
    {
        return $this->csrfToken;
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getLastActivityAt(): DateTimeImmutable
    {
        return $this->lastActivityAt;
    }

    public function touchActivity(?DateTimeImmutable $now = null): void
    {
        $this->lastActivityAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getExpiresAt(): DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getReauthenticatedAt(): ?DateTimeImmutable
    {
        return $this->reauthenticatedAt;
    }

    public function markReauthenticated(?DateTimeImmutable $now = null): void
    {
        $this->reauthenticatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getRevokedAt(): ?DateTimeImmutable
    {
        return $this->revokedAt;
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt !== null;
    }

    public function revoke(?DateTimeImmutable $now = null): void
    {
        $this->revokedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
