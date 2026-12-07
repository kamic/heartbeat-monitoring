<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use App\Application\Service\CreatedSession;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Zentraler Authentifizierungsdienst für Passwort-Login, Rate-Limiting, TOTP, Recovery-Codes & Erst-MFA-Onboarding.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.1.1 / V6.3.1: Zweistufiges Rate-Limiting (IP 15/15m + Benutzer+IP progressiver Backoff) -> HTTP 429
 * - V6.3.3: Zwingende Multi-Faktor-Authentifizierung (kein Vollzugriff nach reinem Passwort-Login)
 * - V6.5.1–V6.5.5: TOTP Einmalverwendung (30s) & Argon2id-gehashte Einmal-Recovery-Codes
 * - V7.2.4: Neue Session-ID nach erfolgreicher MFA-Prüfung bzw. MFA-Onboarding
 * - V16.3.1: Vollständiges UTC-Audit-Logging aller Anmelde- und MFA-Ereignisse inkl. genutztem Faktor
 */
final readonly class AuthService
{
    public const int IP_MAX_FAILURES_PER_WINDOW = 15;
    public const int IP_WINDOW_SECONDS = 900; // 15 Minuten
    public const int USER_IP_BACKOFF_THRESHOLD = 5;
    public const int PENDING_MFA_TTL_SECONDS = 300; // 5 Minuten
    public const int TOTP_SETUP_TTL_SECONDS = 600; // 10 Minuten

    private const string PENDING_MFA_AAD = 'auth:pending_mfa';

    // Statischer gültiger Argon2id-Dummy-Hash für Timing-Angleichung bei unbekannten Konten.
    private const string DUMMY_ARGON2ID_HASH = '$argon2id$v=19$m=65536,t=3,p=1$YWFhYWFhYWFhYWFhYWFhYQ$2H8e2C4n5H5Z2R3b9C2Q2lJ3f6z8R1m5P8k3T1v9W2Y';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private PasswordService $passwordService,
        private CryptoService $cryptoService,
        private TokenGenerator $tokenGenerator,
        private RateLimiterService $rateLimiter,
        private SessionService $sessionService,
        private SettingsService $settingsService,
        private TotpService $totpService,
        private RecoveryCodeService $recoveryCodeService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Schritt 1 des Passwort-Logins (Benutzername oder E-Mail + Passwort Argon2id + Rate-Limiting).
     */
    public function attemptPasswordLogin(
        string $identifier,
        string $password,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): AuthResult {
        $utcNow = $this->toUtc($now);
        $normalizedIdentifier = strtolower(trim($identifier));
        $ipBucket = $this->ipLoginBucket($ipAddress);
        $userIpBucket = $this->userIpLoginBucket($normalizedIdentifier, $ipAddress);

        // 1. Rate-Limits prüfen (ASVS V6.1.1 / V6.3.1) -> 429 vor Passwortprüfung.
        $ipCheck = $this->rateLimiter->check($ipBucket, $utcNow);
        if (!$ipCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $ipCheck->retryAfterSeconds, 'login_ip_limit', null, $utcNow);
        }

        $userIpCheck = $this->rateLimiter->check($userIpBucket, $utcNow);
        if (!$userIpCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $userIpCheck->retryAfterSeconds, 'login_user_ip_backoff', null, $utcNow);
        }

        // 2. Benutzer über Benutzername oder E-Mail laden.
        $user = $normalizedIdentifier !== '' ? $this->findUserByIdentifier($normalizedIdentifier) : null;
        $hashToVerify = ($user instanceof User && $user->isActive())
            ? $user->getPasswordHash()
            : self::DUMMY_ARGON2ID_HASH;

        $passwordValid = $password !== '' && $this->passwordService->verify($password, $hashToVerify);

        if (!$user instanceof User || !$user->isActive() || !$passwordValid) {
            $ipRes = $this->rateLimiter->consume(
                $ipBucket,
                self::IP_MAX_FAILURES_PER_WINDOW,
                self::IP_WINDOW_SECONDS,
                null,
                $utcNow,
            );
            $userIpRes = $this->rateLimiter->recordFailure(
                $userIpBucket,
                self::USER_IP_BACKOFF_THRESHOLD,
                self::IP_WINDOW_SECONDS,
                RateLimiterService::DEFAULT_LOGIN_BACKOFF_SECONDS,
                $utcNow,
            );

            $this->auditLogger->log(
                eventType: 'auth.login.failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user instanceof User ? $user->getId() : null,
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user instanceof User && $user->getId() !== null ? (string) $user->getId() : null,
                details: [
                    'factor' => 'password',
                    'reason' => !$user instanceof User ? 'unknown_user' : (!$user->isActive() ? 'inactive_user' : 'invalid_password'),
                ],
                occurredAt: $utcNow,
            );

            if (!$ipRes->allowed) {
                return new AuthResult(
                    status: AuthResult::STATUS_RATE_LIMITED,
                    retryAfterSeconds: $ipRes->retryAfterSeconds,
                    errorMessage: 'Zu viele fehlgeschlagene Anmeldeversuche. Bitte später erneut versuchen.',
                );
            }

            if (!$userIpRes->allowed) {
                return new AuthResult(
                    status: AuthResult::STATUS_RATE_LIMITED,
                    retryAfterSeconds: $userIpRes->retryAfterSeconds,
                    errorMessage: 'Zu viele fehlgeschlagene Anmeldeversuche. Bitte kurz warten und erneut versuchen.',
                );
            }

            return new AuthResult(
                status: AuthResult::STATUS_INVALID_CREDENTIALS,
                errorMessage: 'Ungültige Anmeldedaten.',
            );
        }

        // Transparentes Rehash bei geänderten Argon2id-Parametern (ASVS V11.1.2)
        if ($this->passwordService->needsRehash($user->getPasswordHash())) {
            $user->setPasswordHash($this->passwordService->hash($password), $utcNow);
            $this->entityManager->flush();
        }

        // 3. MFA-Status prüfen (ADR-05 / ASVS V6.3.3: niemals Vollzugriff ohne 2. Faktor!)
        $hasConfiguredMfa = $this->userHasAnyMfaFactor($user);
        if ($hasConfiguredMfa && !$user->mustSetupMfa()) {
            $pendingToken = $this->createPendingMfaToken($user, $utcNow);

            $this->auditLogger->log(
                eventType: 'auth.password.verified',
                severity: AuditSeverity::Info,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['next_step' => 'mfa_verify'],
                occurredAt: $utcNow,
            );

            return new AuthResult(
                status: AuthResult::STATUS_MFA_REQUIRED,
                pendingMfaToken: $pendingToken,
            );
        }

        // Erst-Login ohne eingerichteten 2. Faktor -> zwingendes MFA-Onboarding (`/mfa/setup`).
        if (!$user->mustSetupMfa()) {
            $user->setMustSetupMfa(true, $utcNow);
            $this->entityManager->flush();
        }

        $this->rateLimiter->reset($userIpBucket);
        $onboardingSession = $this->sessionService->createSession($user, $ipAddress, $userAgent, true, $utcNow);

        $this->auditLogger->log(
            eventType: 'auth.login.mfa_onboarding_required',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['factor' => 'password'],
            occurredAt: $utcNow,
        );

        return new AuthResult(
            status: AuthResult::STATUS_MFA_ONBOARDING_REQUIRED,
            createdSession: $onboardingSession,
            factorUsed: 'password',
        );
    }

    /**
     * Schritt 2 des Logins: Prüft TOTP-Code (mit Replay-Schutz) oder Einmal-Recovery-Code.
     */
    public function verifyMfaLogin(
        string $pendingMfaToken,
        string $code,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): AuthResult {
        $utcNow = $this->toUtc($now);
        $ipBucket = $this->ipLoginBucket($ipAddress);

        $ipCheck = $this->rateLimiter->check($ipBucket, $utcNow);
        if (!$ipCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $ipCheck->retryAfterSeconds, 'mfa_ip_limit', null, $utcNow);
        }

        $user = $this->resolvePendingMfaUser($pendingMfaToken, $utcNow);
        if (!$user instanceof User || !$user->isActive()) {
            return new AuthResult(
                status: AuthResult::STATUS_PENDING_EXPIRED,
                errorMessage: 'Die Anmeldesitzung ist abgelaufen. Bitte erneut anmelden.',
            );
        }

        $mfaUserBucket = $this->userIpMfaBucket((int) $user->getId(), $ipAddress);
        $userCheck = $this->rateLimiter->check($mfaUserBucket, $utcNow);
        if (!$userCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $userCheck->retryAfterSeconds, 'mfa_user_ip_backoff', $user->getId(), $utcNow);
        }

        $factorUsed = null;
        if ($this->totpService->verifyAndConsumeForUser($user, $code, $utcNow)) {
            $factorUsed = 'password+totp';
        } elseif ($this->recoveryCodeService->verifyAndConsume($user, $code, $ipAddress, $utcNow)) {
            $factorUsed = 'password+recovery_code';
        }

        if ($factorUsed === null) {
            $ipRes = $this->rateLimiter->consume(
                $ipBucket,
                self::IP_MAX_FAILURES_PER_WINDOW,
                self::IP_WINDOW_SECONDS,
                null,
                $utcNow,
            );
            $userRes = $this->rateLimiter->recordFailure(
                $mfaUserBucket,
                self::USER_IP_BACKOFF_THRESHOLD,
                self::IP_WINDOW_SECONDS,
                RateLimiterService::DEFAULT_LOGIN_BACKOFF_SECONDS,
                $utcNow,
            );

            $this->auditLogger->log(
                eventType: 'auth.mfa.failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['method' => 'totp_or_recovery'],
                occurredAt: $utcNow,
            );

            if (!$ipRes->allowed) {
                return new AuthResult(
                    status: AuthResult::STATUS_RATE_LIMITED,
                    retryAfterSeconds: $ipRes->retryAfterSeconds,
                    errorMessage: 'Zu viele fehlgeschlagene MFA-Versuche. Bitte später erneut versuchen.',
                );
            }

            if (!$userRes->allowed) {
                return new AuthResult(
                    status: AuthResult::STATUS_RATE_LIMITED,
                    retryAfterSeconds: $userRes->retryAfterSeconds,
                    errorMessage: 'Zu viele fehlgeschlagene MFA-Versuche. Bitte kurz warten.',
                );
            }

            return new AuthResult(
                status: AuthResult::STATUS_INVALID_MFA,
                errorMessage: 'Ungültiger oder bereits verwendeter Bestätigungscode.',
            );
        }

        // Erfolgreiche MFA -> Failure-Buckets zurücksetzen & neue Session erstellen (ASVS V7.2.4).
        $this->rateLimiter->reset($mfaUserBucket);
        $this->rateLimiter->reset($this->userIpLoginBucket($user->getUsername(), $ipAddress));
        $this->rateLimiter->reset($this->userIpLoginBucket($user->getEmail(), $ipAddress));

        $createdSession = $this->sessionService->createSession($user, $ipAddress, $userAgent, true, $utcNow);

        $this->auditLogger->log(
            eventType: 'auth.login.success',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['factor' => $factorUsed],
            occurredAt: $utcNow,
        );

        return new AuthResult(
            status: AuthResult::STATUS_AUTHENTICATED,
            createdSession: $createdSession,
            factorUsed: $factorUsed,
        );
    }

    /**
     * Startet die TOTP-Einrichtung und bindet das temporäre Secret kryptografisch an Benutzer & Session.
     *
     * @return array{provisioning: TotpProvisioningData, setupCookieValue: string}
     */
    public function beginTotpSetup(
        User $user,
        UserSession $session,
        ?DateTimeImmutable $now = null,
    ): array {
        $utcNow = $this->toUtc($now);
        $issuer = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $provisioning = $this->totpService->generateProvisioningData($user, $issuer, $utcNow);

        $payload = json_encode([
            'secret' => $provisioning->secret,
            'exp' => $utcNow->getTimestamp() + self::TOTP_SETUP_TTL_SECONDS,
        ]);
        $encryptedCookie = $this->cryptoService->encrypt(
            $payload !== false ? $payload : '{}',
            $this->buildTotpSetupAad($user, $session),
        );

        return [
            'provisioning' => $provisioning,
            'setupCookieValue' => $encryptedCookie,
        ];
    }

    /**
     * Schließt die TOTP-Einrichtung ab, erzeugt 10 Argon2id-Recovery-Codes und regeneriert die Session (ASVS V7.2.4).
     *
     * @return array{session: CreatedSession, recoveryCodes: list<string>}|null
     */
    public function completeTotpSetup(
        User $user,
        UserSession $currentSession,
        string $setupCookieValue,
        string $verificationCode,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): ?array {
        $utcNow = $this->toUtc($now);

        try {
            $rawJson = $this->cryptoService->decrypt($setupCookieValue, $this->buildTotpSetupAad($user, $currentSession));
        } catch (CryptoException) {
            return null;
        }

        /** @var mixed $decoded */
        $decoded = json_decode($rawJson, true);
        if (
            !is_array($decoded)
            || !is_string($decoded['secret'] ?? null)
            || !is_int($decoded['exp'] ?? null)
            || $decoded['exp'] < $utcNow->getTimestamp()
        ) {
            return null;
        }

        $plainSecret = $decoded['secret'];
        $enabled = $this->totpService->enableForUser($user, $plainSecret, $verificationCode, $utcNow);
        sodium_memzero($plainSecret);

        if (!$enabled) {
            $this->auditLogger->log(
                eventType: 'auth.totp.setup_failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['reason' => 'invalid_verification_code'],
                occurredAt: $utcNow,
            );

            return null;
        }

        $recoveryCodes = $this->recoveryCodeService->generateForUser(
            $user,
            RecoveryCodeService::DEFAULT_CODE_COUNT,
            $ipAddress,
            $utcNow,
        );

        $regeneratedSession = $this->sessionService->regenerateSession(
            $currentSession,
            $ipAddress,
            $userAgent,
            true,
            $utcNow,
        );

        $this->auditLogger->log(
            eventType: 'auth.totp.enabled',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['recovery_codes_generated' => count($recoveryCodes)],
            occurredAt: $utcNow,
        );

        return [
            'session' => $regeneratedSession,
            'recoveryCodes' => $recoveryCodes,
        ];
    }

    public function hasValidPendingMfaToken(string $pendingMfaToken, ?DateTimeImmutable $now = null): bool
    {
        return $this->resolvePendingMfaUser($pendingMfaToken, $this->toUtc($now)) instanceof User;
    }

    public function getPendingMfaUser(string $pendingMfaToken, ?DateTimeImmutable $now = null): ?User
    {
        return $this->resolvePendingMfaUser($pendingMfaToken, $this->toUtc($now));
    }

    /**
     * Führt eine erneute Authentifizierung für sensible Kontoaktionen durch (ASVS V7.5.1 / V7.5.2).
     *
     * Prüft aktuelles Passwort (+ TOTP-Code, sofern TOTP aktiviert ist) unter Rate-Limiting
     * und regeneriert die Session-ID mit frischem `reauthenticatedAt`-Zeitstempel (ASVS V7.2.4).
     */
    public function reauthenticate(
        User $user,
        UserSession $currentSession,
        string $password,
        ?string $totpCode,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): AuthResult {
        $utcNow = $this->toUtc($now);
        $ipBucket = $this->ipLoginBucket($ipAddress);
        $userBucket = $this->userIpLoginBucket($user->getUsername(), $ipAddress);

        $ipCheck = $this->rateLimiter->check($ipBucket, $utcNow);
        if (!$ipCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $ipCheck->retryAfterSeconds, 'reauth_ip_limit', $user->getId(), $utcNow);
        }

        $userCheck = $this->rateLimiter->check($userBucket, $utcNow);
        if (!$userCheck->allowed) {
            return $this->rateLimitedResponse($ipAddress, $userCheck->retryAfterSeconds, 'reauth_user_backoff', $user->getId(), $utcNow);
        }

        $passwordOk = $password !== '' && $this->passwordService->verify($password, $user->getPasswordHash());
        $secondFactorOk = true;

        if ($passwordOk && $user->isTotpEnabled()) {
            $secondFactorOk = is_string($totpCode)
                && $totpCode !== ''
                && $this->totpService->verifyAndConsumeForUser($user, $totpCode, $utcNow);
        }

        if (!$passwordOk || !$secondFactorOk) {
            $ipRes = $this->rateLimiter->consume($ipBucket, self::IP_MAX_FAILURES_PER_WINDOW, self::IP_WINDOW_SECONDS, null, $utcNow);
            $userRes = $this->rateLimiter->recordFailure($userBucket, self::USER_IP_BACKOFF_THRESHOLD, self::IP_WINDOW_SECONDS, RateLimiterService::DEFAULT_LOGIN_BACKOFF_SECONDS, $utcNow);

            $this->auditLogger->log(
                eventType: 'auth.reauth.failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['reason' => !$passwordOk ? 'invalid_password' : 'invalid_totp'],
                occurredAt: $utcNow,
            );

            if (!$ipRes->allowed || !$userRes->allowed) {
                return new AuthResult(
                    status: AuthResult::STATUS_RATE_LIMITED,
                    retryAfterSeconds: !$ipRes->allowed ? $ipRes->retryAfterSeconds : $userRes->retryAfterSeconds,
                    errorMessage: 'Zu viele fehlgeschlagene Bestätigungsversuche. Bitte kurz warten.',
                );
            }

            return new AuthResult(
                status: AuthResult::STATUS_INVALID_CREDENTIALS,
                errorMessage: 'Erneute Authentifizierung fehlgeschlagen.',
            );
        }

        $this->rateLimiter->reset($userBucket);
        $regenerated = $this->sessionService->regenerateSession(
            $currentSession,
            $ipAddress,
            $userAgent,
            true,
            $utcNow,
        );

        $this->auditLogger->log(
            eventType: 'auth.reauth.success',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['factor' => $user->isTotpEnabled() ? 'password+totp' : 'password'],
            occurredAt: $utcNow,
        );

        return new AuthResult(
            status: AuthResult::STATUS_AUTHENTICATED,
            createdSession: $regenerated,
            factorUsed: $user->isTotpEnabled() ? 'password+totp' : 'password',
        );
    }

    private function findUserByIdentifier(string $normalizedIdentifier): ?User
    {
        $user = $this->entityManager->getRepository(User::class)->findOneBy(['username' => $normalizedIdentifier]);
        if ($user instanceof User) {
            return $user;
        }

        $byEmail = $this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalizedIdentifier]);

        return $byEmail instanceof User ? $byEmail : null;
    }

    private function userHasAnyMfaFactor(User $user): bool
    {
        if ($user->isTotpEnabled()) {
            return true;
        }

        $passkeyCount = $this->entityManager->getRepository(UserPasskey::class)->count(['user' => $user]);

        return $passkeyCount > 0;
    }

    private function createPendingMfaToken(User $user, DateTimeImmutable $utcNow): string
    {
        $payload = json_encode([
            'uid' => $user->getId(),
            'exp' => $utcNow->getTimestamp() + self::PENDING_MFA_TTL_SECONDS,
            'nonce' => $this->tokenGenerator->generateHexToken(16),
        ]);

        return $this->cryptoService->encrypt($payload !== false ? $payload : '{}', self::PENDING_MFA_AAD);
    }

    private function resolvePendingMfaUser(string $pendingMfaToken, DateTimeImmutable $utcNow): ?User
    {
        if (trim($pendingMfaToken) === '') {
            return null;
        }

        try {
            $raw = $this->cryptoService->decrypt($pendingMfaToken, self::PENDING_MFA_AAD);
        } catch (CryptoException) {
            return null;
        }

        /** @var mixed $decoded */
        $decoded = json_decode($raw, true);
        if (
            !is_array($decoded)
            || !is_int($decoded['uid'] ?? null)
            || !is_int($decoded['exp'] ?? null)
            || $decoded['exp'] < $utcNow->getTimestamp()
        ) {
            return null;
        }

        $user = $this->entityManager->find(User::class, $decoded['uid']);

        return $user instanceof User && $user->isActive() ? $user : null;
    }

    private function rateLimitedResponse(
        string $ipAddress,
        int $retryAfterSeconds,
        string $reason,
        ?int $actorUserId,
        DateTimeImmutable $utcNow,
    ): AuthResult {
        $this->auditLogger->log(
            eventType: 'security.rate_limit_blocked',
            severity: AuditSeverity::Warning,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'auth',
            targetId: $reason,
            details: ['retry_after_seconds' => $retryAfterSeconds],
            occurredAt: $utcNow,
        );

        return new AuthResult(
            status: AuthResult::STATUS_RATE_LIMITED,
            retryAfterSeconds: $retryAfterSeconds,
            errorMessage: 'Zu viele Anmeldeversuche. Bitte später erneut versuchen.',
        );
    }

    private function ipLoginBucket(string $ipAddress): string
    {
        return 'login_ip:' . substr($this->cryptoService->hashLookupToken(trim($ipAddress)), 0, 32);
    }

    private function userIpLoginBucket(string $normalizedIdentifier, string $ipAddress): string
    {
        return 'login_uid_ip:' . substr($this->cryptoService->hashLookupToken($normalizedIdentifier . '|' . trim($ipAddress)), 0, 32);
    }

    private function userIpMfaBucket(int $userId, string $ipAddress): string
    {
        return 'mfa_uid_ip:' . $userId . ':' . substr($this->cryptoService->hashLookupToken(trim($ipAddress)), 0, 24);
    }

    private function buildTotpSetupAad(User $user, UserSession $session): string
    {
        return 'mfa:setup:' . (string) ($user->getId() ?? 0) . ':' . $session->getId();
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
