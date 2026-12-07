<?php

declare(strict_types=1);

namespace App\Application\Service;

use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Logging\LogSanitizer;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use RuntimeException;

/**
 * Datenbankgestütztes Session-Management nach OWASP ASVS 5.0.0 V7.1–V7.5.
 *
 * - 256-Bit CSPRNG-Session-IDs, in `user_sessions.id` ausschließlich als SHA-256-Hash abgelegt (`V7.2.3`)
 * - Inaktivitäts-Timeout (Standard 30 Min, `V7.3.1`) & absolutes Maximum (Standard 12 Std, `V7.3.2`)
 * - Begrenzung paralleler Sessions (Standard max. 5 -> 6. Session verdrängt älteste, `V7.1.2`)
 * - Atomare Session-Regeneration bei Login/Re-Auth (`V7.2.4`)
 * - Serverseitiger Widerruf bei Logout, Konto-Deaktivierung, Faktor-Änderung oder Admin-Aktion (`V7.4.1`–`V7.4.5`)
 */
final readonly class SessionService
{
    public const int DEFAULT_RECENT_AUTH_SECONDS = 600; // 10 Minuten (ASVS V7.5.1)

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TokenGenerator $tokenGenerator,
        private CryptoService $crypto,
        private SettingsService $settings,
        private AuditLogger $auditLogger,
    ) {
    }

    public function getIdleTimeoutMinutes(): int
    {
        return max(15, min(120, $this->settings->getInt(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES, 30)));
    }

    public function getAbsoluteTimeoutHours(): int
    {
        return max(4, min(24, $this->settings->getInt(SettingsService::KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS, 12)));
    }

    public function getMaxConcurrentSessions(): int
    {
        return max(1, min(20, $this->settings->getInt(SettingsService::KEY_SESSION_MAX_CONCURRENT, 5)));
    }

    public function getAbsoluteTimeoutSeconds(): int
    {
        return $this->getAbsoluteTimeoutHours() * 3600;
    }

    /**
     * Erzeugt eine neue Benutzersitzung, erzwingt das Parallel-Limit und speichert nur den ID-Hash.
     */
    public function createSession(
        User $user,
        string $ipAddress,
        string $userAgent,
        bool $reauthenticated = true,
        ?DateTimeImmutable $now = null,
    ): CreatedSession {
        if (!$user->isActive()) {
            throw new RuntimeException('Für deaktivierte Benutzerkonten kann keine Sitzung erstellt werden.');
        }

        $utcNow = $this->toUtc($now);
        $maxConcurrent = $this->getMaxConcurrentSessions();
        $expiresAt = $utcNow->modify('+' . $this->getAbsoluteTimeoutHours() . ' hours');

        $rawToken = $this->tokenGenerator->generateHexToken(32); // 256 Bit CSPRNG
        $sessionIdHash = $this->crypto->hashLookupToken($rawToken);
        $csrfToken = $this->tokenGenerator->generateHexToken(32); // 256 Bit CSPRNG
        $ipHash = $this->crypto->hashLookupToken(trim($ipAddress));
        $cleanUa = LogSanitizer::sanitizeString($userAgent, 255);
        if ($cleanUa === '') {
            $cleanUa = 'unknown';
        }

        $evictedCount = 0;

        /** @var UserSession $session */
        $session = $this->entityManager->wrapInTransaction(function () use (
            $user,
            $utcNow,
            $maxConcurrent,
            $expiresAt,
            $sessionIdHash,
            $csrfToken,
            $ipHash,
            $cleanUa,
            $reauthenticated,
            &$evictedCount,
        ): UserSession {
            $activeSessions = $this->findActiveSessionsForUser($user, $utcNow);

            // ASVS V7.1.2: Wenn Limit erreicht ist, älteste Sitzung(en) serverseitig widerrufen.
            $toEvict = count($activeSessions) - ($maxConcurrent - 1);
            if ($toEvict > 0) {
                for ($i = 0; $i < $toEvict; $i++) {
                    $activeSessions[$i]->revoke($utcNow);
                    $evictedCount++;
                }
            }

            $newSession = new UserSession(
                sessionIdHash: $sessionIdHash,
                user: $user,
                ipHash: $ipHash,
                userAgent: $cleanUa,
                csrfToken: $csrfToken,
                expiresAt: $expiresAt,
                now: $utcNow,
                reauthenticated: $reauthenticated,
            );

            $this->entityManager->persist($newSession);
            $this->entityManager->flush();

            return $newSession;
        });

        if ($evictedCount > 0) {
            $this->auditLogger->log(
                eventType: 'session.evicted_max_concurrent',
                severity: AuditSeverity::Info,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['evicted_count' => $evictedCount, 'max_concurrent' => $maxConcurrent],
                occurredAt: $utcNow,
            );
        }

        return new CreatedSession($session, $rawToken);
    }

    /**
     * Validiert ein Klartext-Session-Cookie gegen DB-Status, Benutzeraktivität, Inaktivitäts- & Absolut-Timeout.
     */
    public function validateSession(
        string $rawSessionToken,
        bool $touchActivity = true,
        ?DateTimeImmutable $now = null,
    ): ?UserSession {
        if (preg_match('/^[0-9a-f]{64}$/', $rawSessionToken) !== 1) {
            return null;
        }

        $utcNow = $this->toUtc($now);
        $sessionIdHash = $this->crypto->hashLookupToken($rawSessionToken);

        $session = $this->entityManager->find(UserSession::class, $sessionIdHash);
        if (!$session instanceof UserSession) {
            return null;
        }

        if ($session->isRevoked()) {
            return null;
        }

        // ASVS V7.4.2: Deaktiviertes Konto -> Sitzung sofort widerrufen.
        if (!$session->getUser()->isActive()) {
            $session->revoke($utcNow);
            $this->entityManager->flush();

            return null;
        }

        // ASVS V7.3.2: Absolutes Maximum prüfen.
        if ($session->getExpiresAt() <= $utcNow) {
            $session->revoke($utcNow);
            $this->entityManager->flush();

            return null;
        }

        // ASVS V7.3.1: Inaktivitäts-Timeout prüfen.
        $idleDeadline = $session->getLastActivityAt()->modify('+' . $this->getIdleTimeoutMinutes() . ' minutes');
        if ($idleDeadline <= $utcNow) {
            $session->revoke($utcNow);
            $this->entityManager->flush();

            return null;
        }

        if ($touchActivity) {
            $session->touchActivity($utcNow);
            $this->entityManager->flush();
        }

        return $session;
    }

    /**
     * Regeneriert die Session-ID (z. B. nach Login, MFA oder Re-Auth) und terminiert die alte Session (ASVS V7.2.4).
     */
    public function regenerateSession(
        UserSession $currentSession,
        string $ipAddress,
        string $userAgent,
        bool $markReauthenticated = true,
        ?DateTimeImmutable $now = null,
    ): CreatedSession {
        $utcNow = $this->toUtc($now);
        $user = $currentSession->getUser();

        $currentSession->revoke($utcNow);
        $this->entityManager->flush();

        return $this->createSession(
            user: $user,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            reauthenticated: $markReauthenticated,
            now: $utcNow,
        );
    }

    /**
     * Widerruft eine einzelne Sitzung serverseitig (ASVS V7.4.1).
     */
    public function revokeSession(
        UserSession $session,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        string $reason = 'logout',
        ?DateTimeImmutable $now = null,
    ): void {
        if ($session->isRevoked()) {
            return;
        }

        $utcNow = $this->toUtc($now);
        $session->revoke($utcNow);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'session.revoked',
            severity: AuditSeverity::Info,
            actorUserId: $actorUserId ?? $session->getUser()->getId(),
            ipAddress: $ipAddress,
            targetType: 'user_session',
            targetId: substr($session->getId(), 0, 12),
            details: ['reason' => $reason],
            occurredAt: $utcNow,
        );
    }

    /**
     * Widerruft eine Sitzung anhand ihres ID-Hashes (für Konto- & Admin-Verwaltung).
     */
    public function revokeSessionById(
        string $sessionIdHash,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        string $reason = 'manual_revoke',
        ?DateTimeImmutable $now = null,
    ): bool {
        $session = $this->entityManager->find(UserSession::class, $sessionIdHash);
        if (!$session instanceof UserSession || $session->isRevoked()) {
            return false;
        }

        $this->revokeSession($session, $actorUserId, $ipAddress, $reason, $now);

        return true;
    }

    /**
     * Widerruft alle aktiven Sitzungen eines Benutzers (optional mit Ausnahme der aktuellen, ASVS V7.4.2 / V7.4.3).
     */
    public function revokeAllForUser(
        User $user,
        ?string $exceptSessionIdHash = null,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        string $reason = 'revoke_all_user',
        ?DateTimeImmutable $now = null,
    ): int {
        $utcNow = $this->toUtc($now);
        $revoked = 0;

        $this->entityManager->wrapInTransaction(function () use (
            $user,
            $exceptSessionIdHash,
            $utcNow,
            &$revoked,
        ): void {
            $activeSessions = $this->findActiveSessionsForUser($user, $utcNow);
            foreach ($activeSessions as $session) {
                if ($exceptSessionIdHash !== null && hash_equals($exceptSessionIdHash, $session->getId())) {
                    continue;
                }
                $session->revoke($utcNow);
                $revoked++;
            }
            $this->entityManager->flush();
        });

        if ($revoked > 0) {
            $this->auditLogger->log(
                eventType: 'session.revoked_all_user',
                severity: AuditSeverity::Info,
                actorUserId: $actorUserId ?? $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['revoked_count' => $revoked, 'reason' => $reason],
                occurredAt: $utcNow,
            );
        }

        return $revoked;
    }

    /**
     * Admin-Notfallfunktion: Widerruft sämtliche aktiven Sitzungen aller Benutzer (ASVS V7.4.5).
     */
    public function revokeAllGlobal(
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): int {
        $utcNow = $this->toUtc($now);

        $revoked = (int) $this->entityManager->getConnection()->executeStatement(
            'UPDATE user_sessions SET revoked_at = :now WHERE revoked_at IS NULL',
            ['now' => $utcNow->format('Y-m-d H:i:s')],
        );

        $this->entityManager->clear();

        $this->auditLogger->log(
            eventType: 'session.revoked_all_global',
            severity: AuditSeverity::Warning,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'system',
            targetId: 'all_sessions',
            details: ['revoked_count' => $revoked],
            occurredAt: $utcNow,
        );

        return $revoked;
    }

    /**
     * Listet alle aktuell aktiven (nicht widerrufenen, nicht abgelaufenen) Sitzungen eines Benutzers auf.
     *
     * @return list<UserSession>
     */
    public function listActiveForUser(User $user, ?DateTimeImmutable $now = null): array
    {
        return $this->findActiveSessionsForUser($user, $this->toUtc($now));
    }

    /**
     * Prüft, ob die Sitzung innerhalb des Re-Auth-Fensters (< 10 Min) authentifiziert wurde (ASVS V7.5.1).
     */
    public function isRecentlyAuthenticated(
        UserSession $session,
        int $maxAgeSeconds = self::DEFAULT_RECENT_AUTH_SECONDS,
        ?DateTimeImmutable $now = null,
    ): bool {
        $reauthAt = $session->getReauthenticatedAt();
        if ($reauthAt === null) {
            return false;
        }

        $utcNow = $this->toUtc($now);
        $deadline = $reauthAt->modify('+' . max(1, $maxAgeSeconds) . ' seconds');

        return $deadline > $utcNow;
    }

    /**
     * Entfernt alte abgelaufene oder widerrufene Sitzungen aus `user_sessions`.
     */
    public function pruneExpired(int $retainDays = 7, ?DateTimeImmutable $now = null): int
    {
        $utcNow = $this->toUtc($now);
        $cutoff = $utcNow->modify('-' . max(1, $retainDays) . ' days')->format('Y-m-d H:i:s');

        return (int) $this->entityManager->getConnection()->executeStatement(
            'DELETE FROM user_sessions WHERE expires_at < :cutoff OR (revoked_at IS NOT NULL AND revoked_at < :cutoff)',
            ['cutoff' => $cutoff],
        );
    }

    /**
     * @return list<UserSession>
     */
    private function findActiveSessionsForUser(User $user, DateTimeImmutable $utcNow): array
    {
        $idleCutoff = $utcNow->modify('-' . $this->getIdleTimeoutMinutes() . ' minutes');

        /** @var list<UserSession> $sessions */
        $sessions = $this->entityManager
            ->createQueryBuilder()
            ->select('s')
            ->from(UserSession::class, 's')
            ->where('s.user = :user')
            ->andWhere('s.revokedAt IS NULL')
            ->andWhere('s.expiresAt > :now')
            ->andWhere('s.lastActivityAt > :idleCutoff')
            ->setParameter('user', $user)
            ->setParameter('now', $utcNow)
            ->setParameter('idleCutoff', $idleCutoff)
            ->orderBy('s.createdAt', 'ASC')
            ->getQuery()
            ->getResult();

        return $sessions;
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
