<?php

declare(strict_types=1);

namespace App\Application\Service\Account;

use App\Application\Security\AuthorizationException;
use App\Application\Security\AuthorizationService;
use App\Application\Service\CreatedSession;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Konto-Selbstverwaltung für eingeloggte Benutzer (`Admin` & `Viewer`, T2.6).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.2.2 / V6.2.3: Passwortänderung mit Prüfung des aktuellen Passworts & L2-Passwortpolicy
 * - V7.4.3: Option, nach Passwort-/MFA-Änderung alle anderen aktiven Sessions zu beenden
 * - V7.5.1: Verpflichtende frische Re-Authentifizierung (< 10 Min) vor Kontoänderungen
 * - V7.5.2: Übersicht & gezielter Widerruf eigener aktiver Sitzungen
 */
final readonly class AccountService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private PasswordService $passwordService,
        private SessionService $sessionService,
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Ändert das eigene Passwort nach Re-Auth-Prüfung und Prüfung des aktuellen Passworts.
     *
     * @return array{session: CreatedSession, revoked_other_sessions: int}
     */
    public function changePassword(
        User $user,
        UserSession $currentSession,
        string $currentPassword,
        string $newPassword,
        string $newPasswordConfirm,
        bool $revokeOtherSessions,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): array {
        $utcNow = $this->toUtc($now);
        $this->assertRecentAuth($currentSession, $utcNow);

        // ASVS V6.2.3: Aktuelles Passwort muss korrekt bestätigt werden.
        if ($currentPassword === '' || !$this->passwordService->verify($currentPassword, $user->getPasswordHash())) {
            $this->auditLogger->log(
                eventType: 'account.password_change.failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['reason' => 'invalid_current_password'],
                occurredAt: $utcNow,
            );

            throw new AccountValidationException(['Das aktuelle Passwort ist nicht korrekt.']);
        }

        $errors = [];
        if ($newPassword !== $newPasswordConfirm) {
            $errors[] = 'Neues Passwort und Bestätigung stimmen nicht überein.';
        }

        if ($newPassword === $currentPassword) {
            $errors[] = 'Das neue Passwort muss sich vom aktuellen Passwort unterscheiden.';
        }

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $emailPrefix = explode('@', $user->getEmail(), 2)[0];
        $contextWords = array_values(array_filter([$user->getUsername(), $emailPrefix, $appName], static fn (string $w): bool => $w !== ''));

        $policyResult = $this->passwordService->validatePolicy($newPassword, $contextWords);
        if (!$policyResult->valid) {
            foreach ($policyResult->errors as $err) {
                $errors[] = $err;
            }
        }

        if ($errors !== []) {
            throw new AccountValidationException($errors);
        }

        $newHash = $this->passwordService->hash($newPassword);
        $user->setPasswordHash($newHash, $utcNow);
        $this->entityManager->flush();

        // Aktuelle Session regenerieren (ASVS V7.2.4) und optional alle anderen Sessions beenden (ASVS V7.4.3).
        $regenerated = $this->sessionService->regenerateSession(
            $currentSession,
            $ipAddress,
            $userAgent,
            true,
            $utcNow,
        );

        $revokedOthers = 0;
        if ($revokeOtherSessions) {
            $revokedOthers = $this->sessionService->revokeAllForUser(
                $user,
                $regenerated->session->getId(),
                $user->getId(),
                $ipAddress,
                'password_change',
                $utcNow,
            );
        }

        $this->auditLogger->log(
            eventType: 'account.password_changed',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['revoked_other_sessions' => $revokedOthers],
            occurredAt: $utcNow,
        );

        return [
            'session' => $regenerated,
            'revoked_other_sessions' => $revokedOthers,
        ];
    }

    /**
     * Ändert die eigene E-Mail-Adresse (erfordert frische Re-Authentifizierung, ASVS V7.5.1).
     */
    public function changeEmail(
        User $user,
        UserSession $currentSession,
        string $newEmail,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $utcNow = $this->toUtc($now);
        $this->assertRecentAuth($currentSession, $utcNow);

        $normalized = strtolower(trim($newEmail));
        if (
            $normalized === ''
            || strlen($normalized) > 254
            || preg_match('/[\r\n\x00]/', $normalized) === 1
            || filter_var($normalized, FILTER_VALIDATE_EMAIL) === false
        ) {
            throw new AccountValidationException(['Bitte eine gültige E-Mail-Adresse angeben.']);
        }

        if ($normalized === $user->getEmail()) {
            return;
        }

        $existing = $this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalized]);
        if ($existing instanceof User && $existing->getId() !== $user->getId()) {
            throw new AccountValidationException(['Diese E-Mail-Adresse wird bereits verwendet.']);
        }

        $oldEmail = $user->getEmail();
        $user->setEmail($normalized, $utcNow);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'account.email_changed',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['old_email' => $oldEmail, 'new_email' => $normalized],
            occurredAt: $utcNow,
        );
    }

    /**
     * Aktualisiert benutzerspezifische Ruhezeiten (Quiet Hours) und Tagesbericht-Präferenz.
     */
    public function updateNotificationPreferences(
        User $user,
        bool $quietHoursEnabled,
        ?string $quietStart,
        ?string $quietEnd,
        string $timezone,
        bool $dailyDigestEnabled,
        ?DateTimeImmutable $now = null,
    ): void {
        $errors = [];
        $cleanTz = trim($timezone) !== '' ? trim($timezone) : 'Europe/Vienna';

        if (!in_array($cleanTz, DateTimeZone::listIdentifiers(), true)) {
            $errors[] = 'Ungültige Zeitzone angegeben.';
        }

        $cleanStart = $quietStart !== null ? trim($quietStart) : null;
        $cleanEnd = $quietEnd !== null ? trim($quietEnd) : null;

        if ($quietHoursEnabled) {
            if ($cleanStart === null || preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $cleanStart) !== 1) {
                $errors[] = 'Ruhezeit-Beginn muss im Format HH:MM (00:00–23:59) angegeben werden.';
            }
            if ($cleanEnd === null || preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $cleanEnd) !== 1) {
                $errors[] = 'Ruhezeit-Ende muss im Format HH:MM (00:00–23:59) angegeben werden.';
            }
        }

        if ($errors !== []) {
            throw new AccountValidationException($errors);
        }

        $utcNow = $this->toUtc($now);
        $user->configureQuietHours($quietHoursEnabled, $cleanStart, $cleanEnd, $cleanTz, $utcNow);
        $user->setDailyDigestEnabled($dailyDigestEnabled, $utcNow);
        $this->entityManager->flush();
    }

    /**
     * Deaktiviert TOTP nur, wenn mindestens ein Passkey als alternativer MFA-Faktor existiert (ASVS V6.3.3 / V7.5.1).
     */
    public function disableTotp(
        User $user,
        UserSession $currentSession,
        bool $revokeOtherSessions,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): int {
        $utcNow = $this->toUtc($now);
        $this->assertRecentAuth($currentSession, $utcNow);

        $passkeyCount = $this->entityManager->getRepository(UserPasskey::class)->count(['user' => $user]);
        if ($passkeyCount <= 0) {
            throw new AccountValidationException([
                'TOTP kann nicht deaktiviert werden, solange kein Passkey als Ersatz-MFA-Faktor registriert ist.',
            ]);
        }

        $user->disableTotp($utcNow);
        $this->entityManager->flush();

        $revokedOthers = 0;
        if ($revokeOtherSessions) {
            $revokedOthers = $this->sessionService->revokeAllForUser(
                $user,
                $currentSession->getId(),
                $user->getId(),
                $ipAddress,
                'totp_disabled',
                $utcNow,
            );
        }

        $this->auditLogger->log(
            eventType: 'auth.totp.disabled',
            severity: AuditSeverity::Warning,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['revoked_other_sessions' => $revokedOthers],
            occurredAt: $utcNow,
        );

        return $revokedOthers;
    }

    /**
     * Listet alle eigenen aktiven Sitzungen (ohne Klartext-Tokens) auf (ASVS V7.5.2).
     *
     * @return list<array<string, mixed>>
     */
    public function listOwnActiveSessions(
        User $user,
        UserSession $currentSession,
        ?DateTimeImmutable $now = null,
    ): array {
        $sessions = $this->sessionService->listActiveForUser($user, $now);
        $result = [];

        foreach ($sessions as $session) {
            $result[] = [
                'id' => $session->getId(),
                'is_current' => hash_equals($currentSession->getId(), $session->getId()),
                'user_agent' => $session->getUserAgent(),
                'created_at' => $session->getCreatedAt()->format('Y-m-d\TH:i:s\Z'),
                'last_activity_at' => $session->getLastActivityAt()->format('Y-m-d\TH:i:s\Z'),
                'expires_at' => $session->getExpiresAt()->format('Y-m-d\TH:i:s\Z'),
            ];
        }

        return $result;
    }

    /**
     * Widerruft eine bestimmte eigene Sitzung (erfordert Re-Auth & Eigentumsprüfung, ASVS V7.5.2).
     */
    public function revokeOwnSession(
        User $user,
        UserSession $currentSession,
        string $targetSessionIdHash,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): bool {
        $utcNow = $this->toUtc($now);
        $this->assertRecentAuth($currentSession, $utcNow);

        $target = $this->entityManager->find(UserSession::class, $targetSessionIdHash);
        if (!$target instanceof UserSession || $target->isRevoked()) {
            return false;
        }

        if ($target->getUser()->getId() !== $user->getId()) {
            $this->auditLogger->log(
                eventType: 'authz.denied',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user_session',
                targetId: $targetSessionIdHash,
                details: ['action' => 'account.session.revoke_own', 'reason' => 'not_session_owner'],
                occurredAt: $utcNow,
            );

            throw new AuthorizationException('Zugriff verweigert: Nur eigene Sitzungen dürfen hier widerrufen werden.');
        }

        $this->authorizationService->assertCanRevokeSession($user, $target, $ipAddress);
        $this->sessionService->revokeSession($target, $user->getId(), $ipAddress, 'user_self_revoke', $utcNow);

        return true;
    }

    /**
     * Widerruft alle anderen aktiven eigenen Sitzungen (ASVS V7.5.2).
     */
    public function revokeAllOtherOwnSessions(
        User $user,
        UserSession $currentSession,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): int {
        $utcNow = $this->toUtc($now);
        $this->assertRecentAuth($currentSession, $utcNow);

        return $this->sessionService->revokeAllForUser(
            $user,
            $currentSession->getId(),
            $user->getId(),
            $ipAddress,
            'user_revoke_other_sessions',
            $utcNow,
        );
    }

    private function assertRecentAuth(UserSession $currentSession, DateTimeImmutable $utcNow): void
    {
        if (!$this->sessionService->isRecentlyAuthenticated($currentSession, SessionService::DEFAULT_RECENT_AUTH_SECONDS, $utcNow)) {
            throw new AuthorizationException('Erneute Authentifizierung erforderlich.');
        }
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
