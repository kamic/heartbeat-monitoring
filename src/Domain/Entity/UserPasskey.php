<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Registrierter WebAuthn-/FIDO2-Passkey eines Benutzers (`user_passkeys`, ADR-05).
 */
#[ORM\Entity]
#[ORM\Table(name: 'user_passkeys')]
#[ORM\UniqueConstraint(name: 'uniq_user_passkeys_credential_id', columns: ['credential_id'])]
#[ORM\Index(name: 'idx_user_passkeys_user', columns: ['user_id'])]
class UserPasskey
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    #[ORM\Column(name: 'credential_id', type: Types::STRING, length: 255)]
    private string $credentialId;

    #[ORM\Column(name: 'public_key_credential_source_json', type: Types::TEXT)]
    private string $publicKeyCredentialSourceJson;

    #[ORM\Column(name: 'label', type: Types::STRING, length: 100)]
    private string $label;

    #[ORM\Column(name: 'sign_count', type: Types::INTEGER)]
    private int $signCount;

    #[ORM\Column(name: 'last_used_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $lastUsedAt = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    public function __construct(
        User $user,
        string $credentialId,
        string $publicKeyCredentialSourceJson,
        string $label,
        int $signCount = 0,
        ?DateTimeImmutable $createdAt = null,
    ) {
        $this->user = $user;
        $this->credentialId = $credentialId;
        $this->publicKeyCredentialSourceJson = $publicKeyCredentialSourceJson;
        $this->label = $label;
        $this->signCount = $signCount;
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

    public function getCredentialId(): string
    {
        return $this->credentialId;
    }

    public function getPublicKeyCredentialSourceJson(): string
    {
        return $this->publicKeyCredentialSourceJson;
    }

    public function getLabel(): string
    {
        return $this->label;
    }

    public function setLabel(string $label): void
    {
        $this->label = $label;
    }

    public function getSignCount(): int
    {
        return $this->signCount;
    }

    public function getLastUsedAt(): ?DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function recordUsage(
        int $newSignCount,
        string $updatedCredentialSourceJson,
        ?DateTimeImmutable $usedAt = null,
    ): void {
        $this->signCount = $newSignCount;
        $this->publicKeyCredentialSourceJson = $updatedCredentialSourceJson;
        $this->lastUsedAt = $usedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }
}
