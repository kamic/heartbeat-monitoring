<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Gehashte Einmal-Recovery-Codes je Benutzer (`user_recovery_codes`, ASVS V6.5.2).
 */
#[ORM\Entity]
#[ORM\Table(name: 'user_recovery_codes')]
#[ORM\Index(name: 'idx_recovery_codes_user', columns: ['user_id'])]
#[ORM\Index(name: 'idx_recovery_codes_user_used', columns: ['user_id', 'used_at'])]
class UserRecoveryCode
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    #[ORM\Column(name: 'code_hash', type: Types::STRING, length: 255)]
    private string $codeHash;

    #[ORM\Column(name: 'used_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $usedAt = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    public function __construct(
        User $user,
        string $codeHash,
        ?DateTimeImmutable $createdAt = null,
    ) {
        $this->user = $user;
        $this->codeHash = $codeHash;
        $this->createdAt = $createdAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getUser(): User
    {
        return $this->user;
    }

    public function getCodeHash(): string
    {
        return $this->codeHash;
    }

    public function getUsedAt(): ?DateTimeImmutable
    {
        return $this->usedAt;
    }

    public function isUsed(): bool
    {
        return $this->usedAt !== null;
    }

    public function markAsUsed(?DateTimeImmutable $usedAt = null): void
    {
        $this->usedAt = $usedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }
}
