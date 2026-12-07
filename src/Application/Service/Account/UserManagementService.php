<?php

declare(strict_types=1);

namespace App\Application\Service\Account;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Administrative Benutzerverwaltung (CRUD, Rollen, Standort-Zuweisung, Deaktivierung & Session-Widerruf, T2.6).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V8.2.1 / V8.3.1: Jede Operation erzwingt `AuthorizationService::assertAdmin()` auf Service-Ebene
 * - V7.4.2: Deaktivierung oder Löschung eines Kontos widerruft sofort alle aktiven Sessions
 * - V7.4.5: Admins können Sessions einzelner fremder Benutzer sowie aller Benutzer global widerrufen
 * - Schutz vor Selbst-Aussperrung: Der letzte aktive Administrator kann weder gelöscht, deaktiviert noch herabgestuft werden
 */
final readonly class UserManagementService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private AuthorizationService $authorizationService,
        private PasswordService $passwordService,
        private SessionService $sessionService,
        private SettingsService $settingsService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * @return list<User>
     */
    public function listUsers(User $actor, ?string $ipAddress = null): array
    {
        $this->authorizationService->assertAdmin($actor, 'admin.users.list', $ipAddress);

        /** @var list<User> $users */
        $users = $this->entityManager->getRepository(User::class)->findBy([], ['username' => 'ASC']);

        return $users;
    }

    /**
     * Erstellt ein neues Benutzerkonto mit zwingendem Erst-MFA-Onboarding (`mustSetupMfa = true`).
     *
     * @param list<int> $locationIds
     */
    public function createUser(
        User $actor,
        string $username,
        string $email,
        string $initialPassword,
        UserRole $role,
        array $locationIds,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): User {
        $this->authorizationService->assertAdmin($actor, 'admin.users.create', $ipAddress);

        $normalizedUsername = strtolower(trim($username));
        $normalizedEmail = strtolower(trim($email));
        $errors = [];

        if (preg_match('/^[a-z0-9._-]{3,50}$/', $normalizedUsername) !== 1) {
            $errors[] = 'Benutzername muss 3 bis 50 Zeichen lang sein (nur a-z, 0-9, Punkt, Unterstrich, Bindestrich).';
        } elseif ($this->entityManager->getRepository(User::class)->findOneBy(['username' => $normalizedUsername]) instanceof User) {
            $errors[] = 'Dieser Benutzername ist bereits vergeben.';
        }

        if (
            $normalizedEmail === ''
            || strlen($normalizedEmail) > 254
            || preg_match('/[\r\n\x00]/', $normalizedEmail) === 1
            || filter_var($normalizedEmail, FILTER_VALIDATE_EMAIL) === false
        ) {
            $errors[] = 'Bitte eine gültige E-Mail-Adresse angeben.';
        } elseif ($this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalizedEmail]) instanceof User) {
            $errors[] = 'Diese E-Mail-Adresse ist bereits vergeben.';
        }

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $emailPrefix = explode('@', $normalizedEmail, 2)[0];
        $contextWords = array_values(array_filter([$normalizedUsername, $emailPrefix, $appName], static fn (string $w): bool => $w !== ''));

        $policyResult = $this->passwordService->validatePolicy($initialPassword, $contextWords);
        if (!$policyResult->valid) {
            foreach ($policyResult->errors as $err) {
                $errors[] = $err;
            }
        }

        $locations = $this->resolveLocations($locationIds, $errors);

        if ($errors !== []) {
            throw new AccountValidationException($errors);
        }

        $utcNow = $this->toUtc($now);
        $user = new User(
            username: $normalizedUsername,
            email: $normalizedEmail,
            passwordHash: $this->passwordService->hash($initialPassword),
            role: $role,
            now: $utcNow,
        );
        $user->setActive(true, $utcNow);
        $user->setMustSetupMfa(true, $utcNow);

        foreach ($locations as $location) {
            $user->assignLocation($location);
        }

        $this->entityManager->persist($user);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'admin.user.created',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: [
                'username' => $user->getUsername(),
                'role' => $user->getRole()->value,
                'assigned_location_count' => count($locations),
            ],
            occurredAt: $utcNow,
        );

        return $user;
    }

    /**
     * Aktualisiert E-Mail, Rolle, Aktivstatus und Standort-Zuweisungen eines Benutzers.
     *
     * @param list<int> $locationIds
     */
    public function updateUser(
        User $actor,
        int $targetUserId,
        string $email,
        UserRole $newRole,
        bool $isActive,
        array $locationIds,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): User {
        $this->authorizationService->assertAdmin($actor, 'admin.users.update', $ipAddress);

        $target = $this->entityManager->find(User::class, $targetUserId);
        if (!$target instanceof User) {
            throw new AccountValidationException(['Benutzerkonto wurde nicht gefunden.']);
        }

        $wasActive = $target->isActive();
        $wasActiveAdmin = $wasActive && $target->getRole() === UserRole::Admin;
        $remainsActiveAdmin = $isActive && $newRole === UserRole::Admin;

        if ($wasActiveAdmin && !$remainsActiveAdmin && $this->countActiveAdmins() <= 1) {
            throw new AccountValidationException([
                'Der letzte aktive Administrator kann weder herabgestuft noch deaktiviert werden.',
            ]);
        }

        $normalizedEmail = strtolower(trim($email));
        $errors = [];

        if (
            $normalizedEmail === ''
            || strlen($normalizedEmail) > 254
            || preg_match('/[\r\n\x00]/', $normalizedEmail) === 1
            || filter_var($normalizedEmail, FILTER_VALIDATE_EMAIL) === false
        ) {
            $errors[] = 'Bitte eine gültige E-Mail-Adresse angeben.';
        } else {
            $existing = $this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalizedEmail]);
            if ($existing instanceof User && $existing->getId() !== $target->getId()) {
                $errors[] = 'Diese E-Mail-Adresse wird bereits verwendet.';
            }
        }

        $locations = $this->resolveLocations($locationIds, $errors);
        if ($errors !== []) {
            throw new AccountValidationException($errors);
        }

        $utcNow = $this->toUtc($now);
        $target->setEmail($normalizedEmail, $utcNow);
        $target->setRole($newRole, $utcNow);
        $target->setActive($isActive, $utcNow);

        // Standort-Zuweisungen synchronisieren
        foreach ($target->getLocations()->toArray() as $currentLoc) {
            $target->removeLocation($currentLoc);
        }
        foreach ($locations as $loc) {
            $target->assignLocation($loc);
        }

        $this->entityManager->flush();

        // ASVS V7.4.2: Bei Deaktivierung sofort alle aktiven Sitzungen widerrufen.
        $revokedSessions = 0;
        if ($wasActive && !$isActive) {
            $revokedSessions = $this->sessionService->revokeAllForUser(
                $target,
                null,
                $actor->getId(),
                $ipAddress,
                'account_deactivated',
                $utcNow,
            );
        }

        $this->auditLogger->log(
            eventType: 'admin.user.updated',
            severity: ($wasActive && !$isActive) ? AuditSeverity::Warning : AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: (string) $targetUserId,
            details: [
                'role' => $newRole->value,
                'is_active' => $isActive,
                'assigned_location_count' => count($locations),
                'revoked_sessions' => $revokedSessions,
            ],
            occurredAt: $utcNow,
        );

        return $target;
    }

    /**
     * Deaktiviert ein Benutzerkonto und widerruft sofort alle zugehörigen aktiven Sessions (ASVS V7.4.2).
     */
    public function deactivateUser(
        User $actor,
        int $targetUserId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): int {
        $this->authorizationService->assertAdmin($actor, 'admin.users.deactivate', $ipAddress);

        $target = $this->entityManager->find(User::class, $targetUserId);
        if (!$target instanceof User) {
            throw new AccountValidationException(['Benutzerkonto wurde nicht gefunden.']);
        }

        if ($target->isActive() && $target->getRole() === UserRole::Admin && $this->countActiveAdmins() <= 1) {
            throw new AccountValidationException(['Der letzte aktive Administrator kann nicht deaktiviert werden.']);
        }

        $utcNow = $this->toUtc($now);
        $target->setActive(false, $utcNow);
        $this->entityManager->flush();

        $revokedCount = $this->sessionService->revokeAllForUser(
            $target,
            null,
            $actor->getId(),
            $ipAddress,
            'account_deactivated',
            $utcNow,
        );

        $this->auditLogger->log(
            eventType: 'admin.user.deactivated',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: (string) $targetUserId,
            details: ['revoked_sessions' => $revokedCount],
            occurredAt: $utcNow,
        );

        return $revokedCount;
    }

    /**
     * Löscht ein Benutzerkonto nach Schutzprüfung (kein Selbst-Löschen, nicht letzter aktiver Admin, ASVS V7.4.2).
     */
    public function deleteUser(
        User $actor,
        int $targetUserId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertAdmin($actor, 'admin.users.delete', $ipAddress);

        $target = $this->entityManager->find(User::class, $targetUserId);
        if (!$target instanceof User) {
            throw new AccountValidationException(['Benutzerkonto wurde nicht gefunden.']);
        }

        if ($actor->getId() === $target->getId()) {
            throw new AccountValidationException(['Das eigene Administratorkonto kann nicht gelöscht werden.']);
        }

        if ($target->isActive() && $target->getRole() === UserRole::Admin && $this->countActiveAdmins() <= 1) {
            throw new AccountValidationException(['Der letzte aktive Administrator kann nicht gelöscht werden.']);
        }

        $utcNow = $this->toUtc($now);
        $deletedUsername = $target->getUsername();

        // Sessions explizit vor dem Löschen widerrufen (ASVS V7.4.2).
        $this->sessionService->revokeAllForUser(
            $target,
            null,
            $actor->getId(),
            $ipAddress,
            'account_deleted',
            $utcNow,
        );

        $this->entityManager->remove($target);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'admin.user.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: (string) $targetUserId,
            details: ['username' => $deletedUsername],
            occurredAt: $utcNow,
        );
    }

    /**
     * Widerruft alle aktiven Sessions eines bestimmten Benutzers (ASVS V7.4.5).
     */
    public function revokeUserSessions(
        User $actor,
        int $targetUserId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): int {
        $this->authorizationService->assertAdmin($actor, 'admin.sessions.revoke_user', $ipAddress);

        $target = $this->entityManager->find(User::class, $targetUserId);
        if (!$target instanceof User) {
            throw new AccountValidationException(['Benutzerkonto wurde nicht gefunden.']);
        }

        return $this->sessionService->revokeAllForUser(
            $target,
            null,
            $actor->getId(),
            $ipAddress,
            'admin_revoke_user_sessions',
            $now,
        );
    }

    /**
     * Widerruft sämtliche aktiven Sessions aller Benutzer global (ASVS V7.4.5).
     */
    public function revokeAllSessionsGlobal(
        User $actor,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): int {
        $this->authorizationService->assertAdmin($actor, 'admin.sessions.revoke_all', $ipAddress);

        return $this->sessionService->revokeAllGlobal($actor->getId(), $ipAddress, $now);
    }

    private function countActiveAdmins(): int
    {
        return $this->entityManager->getRepository(User::class)->count([
            'role' => UserRole::Admin,
            'isActive' => true,
        ]);
    }

    /**
     * @param list<int> $locationIds
     * @param list<string> $errors
     *
     * @return list<Location>
     */
    private function resolveLocations(array $locationIds, array &$errors): array
    {
        $resolved = [];
        $uniqueIds = array_values(array_unique($locationIds));

        foreach ($uniqueIds as $id) {
            $loc = $this->entityManager->find(Location::class, $id);
            if (!$loc instanceof Location) {
                $errors[] = sprintf('Standort mit ID %d wurde nicht gefunden.', $id);
                continue;
            }
            $resolved[] = $loc;
        }

        return $resolved;
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
