<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\UserRole;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Benutzerkonto (`users`) inkl. Rolle, MFA-Status, TOTP-Replay-Schutz (`V6.5.1`),
 * Ruhezeiten (Quiet Hours) und Standort-Zuweisungen (`user_locations`).
 */
#[ORM\Entity]
#[ORM\Table(name: 'users')]
#[ORM\UniqueConstraint(name: 'uniq_users_username', columns: ['username'])]
#[ORM\UniqueConstraint(name: 'uniq_users_email', columns: ['email'])]
class User
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'username', type: Types::STRING, length: 50)]
    private string $username;

    #[ORM\Column(name: 'email', type: Types::STRING, length: 254)]
    private string $email;

    #[ORM\Column(name: 'password_hash', type: Types::STRING, length: 255)]
    private string $passwordHash;

    #[ORM\Column(name: 'role', type: Types::STRING, length: 20, enumType: UserRole::class)]
    private UserRole $role;

    #[ORM\Column(name: 'is_active', type: Types::BOOLEAN)]
    private bool $isActive = true;

    #[ORM\Column(name: 'must_setup_mfa', type: Types::BOOLEAN)]
    private bool $mustSetupMfa = true;

    #[ORM\Column(name: 'totp_secret_enc', type: Types::TEXT, nullable: true)]
    private ?string $totpSecretEnc = null;

    #[ORM\Column(name: 'totp_enabled', type: Types::BOOLEAN)]
    private bool $totpEnabled = false;

    #[ORM\Column(name: 'totp_last_time_slice', type: Types::INTEGER, nullable: true)]
    private ?int $totpLastTimeSlice = null;

    #[ORM\Column(name: 'quiet_hours_enabled', type: Types::BOOLEAN)]
    private bool $quietHoursEnabled = false;

    #[ORM\Column(name: 'quiet_hours_start', type: Types::STRING, length: 5, nullable: true)]
    private ?string $quietHoursStart = null;

    #[ORM\Column(name: 'quiet_hours_end', type: Types::STRING, length: 5, nullable: true)]
    private ?string $quietHoursEnd = null;

    #[ORM\Column(name: 'quiet_hours_tz', type: Types::STRING, length: 64)]
    private string $quietHoursTz = 'Europe/Vienna';

    #[ORM\Column(name: 'daily_digest_enabled', type: Types::BOOLEAN)]
    private bool $dailyDigestEnabled = false;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $updatedAt;

    /**
     * Zugewiesene Standorte für `Viewer`-Berechtigungen (Tabelle `user_locations`).
     *
     * @var Collection<int, Location>
     */
    #[ORM\ManyToMany(targetEntity: Location::class)]
    #[ORM\JoinTable(name: 'user_locations')]
    #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
    #[ORM\InverseJoinColumn(name: 'location_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
    private Collection $locations;

    public function __construct(
        string $username,
        string $email,
        string $passwordHash,
        UserRole $role = UserRole::Viewer,
        ?DateTimeImmutable $now = null,
    ) {
        $timestamp = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->username = $username;
        $this->email = $email;
        $this->passwordHash = $passwordHash;
        $this->role = $role;
        $this->createdAt = $timestamp;
        $this->updatedAt = $timestamp;
        $this->locations = new ArrayCollection();
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getUsername(): string
    {
        return $this->username;
    }

    public function setUsername(string $username, ?DateTimeImmutable $now = null): void
    {
        $this->username = $username;
        $this->touch($now);
    }

    public function getEmail(): string
    {
        return $this->email;
    }

    public function setEmail(string $email, ?DateTimeImmutable $now = null): void
    {
        $this->email = $email;
        $this->touch($now);
    }

    public function getPasswordHash(): string
    {
        return $this->passwordHash;
    }

    public function setPasswordHash(string $passwordHash, ?DateTimeImmutable $now = null): void
    {
        $this->passwordHash = $passwordHash;
        $this->touch($now);
    }

    public function getRole(): UserRole
    {
        return $this->role;
    }

    public function setRole(UserRole $role, ?DateTimeImmutable $now = null): void
    {
        $this->role = $role;
        $this->touch($now);
    }

    public function isAdmin(): bool
    {
        return $this->role === UserRole::Admin;
    }

    public function isActive(): bool
    {
        return $this->isActive;
    }

    public function setActive(bool $active, ?DateTimeImmutable $now = null): void
    {
        $this->isActive = $active;
        $this->touch($now);
    }

    public function mustSetupMfa(): bool
    {
        return $this->mustSetupMfa;
    }

    public function setMustSetupMfa(bool $mustSetupMfa, ?DateTimeImmutable $now = null): void
    {
        $this->mustSetupMfa = $mustSetupMfa;
        $this->touch($now);
    }

    public function getTotpSecretEnc(): ?string
    {
        return $this->totpSecretEnc;
    }

    public function isTotpEnabled(): bool
    {
        return $this->totpEnabled;
    }

    public function getTotpLastTimeSlice(): ?int
    {
        return $this->totpLastTimeSlice;
    }

    public function enableTotp(string $encryptedSecret, ?DateTimeImmutable $now = null): void
    {
        $this->totpSecretEnc = $encryptedSecret;
        $this->totpEnabled = true;
        $this->mustSetupMfa = false;
        $this->touch($now);
    }

    public function disableTotp(?DateTimeImmutable $now = null): void
    {
        $this->totpSecretEnc = null;
        $this->totpEnabled = false;
        $this->totpLastTimeSlice = null;
        $this->touch($now);
    }

    public function setTotpLastTimeSlice(int $timeSlice, ?DateTimeImmutable $now = null): void
    {
        $this->totpLastTimeSlice = $timeSlice;
        $this->touch($now);
    }

    public function isQuietHoursEnabled(): bool
    {
        return $this->quietHoursEnabled;
    }

    public function getQuietHoursStart(): ?string
    {
        return $this->quietHoursStart;
    }

    public function getQuietHoursEnd(): ?string
    {
        return $this->quietHoursEnd;
    }

    public function getQuietHoursTz(): string
    {
        return $this->quietHoursTz;
    }

    public function configureQuietHours(
        bool $enabled,
        ?string $start,
        ?string $end,
        string $timezone = 'Europe/Vienna',
        ?DateTimeImmutable $now = null,
    ): void {
        $this->quietHoursEnabled = $enabled;
        $this->quietHoursStart = $start;
        $this->quietHoursEnd = $end;
        $this->quietHoursTz = $timezone;
        $this->touch($now);
    }

    public function isDailyDigestEnabled(): bool
    {
        return $this->dailyDigestEnabled;
    }

    public function setDailyDigestEnabled(bool $enabled, ?DateTimeImmutable $now = null): void
    {
        $this->dailyDigestEnabled = $enabled;
        $this->touch($now);
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getUpdatedAt(): DateTimeImmutable
    {
        return $this->updatedAt;
    }

    /**
     * @return Collection<int, Location>
     */
    public function getLocations(): Collection
    {
        return $this->locations;
    }

    public function assignLocation(Location $location): void
    {
        if (!$this->locations->contains($location)) {
            $this->locations->add($location);
        }
    }

    public function removeLocation(Location $location): void
    {
        $this->locations->removeElement($location);
    }

    private function touch(?DateTimeImmutable $now): void
    {
        $this->updatedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
