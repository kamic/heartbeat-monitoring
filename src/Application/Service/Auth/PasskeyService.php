<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use App\Application\Security\AuthorizationService;
use App\Application\Service\CreatedSession;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use Cose\Algorithm\Manager as CoseAlgorithmManager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\EdDSA\Ed25519;
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Algorithms;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Counter\ThrowExceptionIfInvalid;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * WebAuthn-/FIDO2-Passkey-Verwaltung auf Basis von `web-auth/webauthn-lib` v5.3 (T2.5).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.3.3 / V6.3.4: Passwortloser Discoverable-Login mit `userVerification=required` & Passkey als 2. Faktor
 * - V6.5.6: Widerruf/Löschung einzelner Passkeys mit Schutz vor Verlust des letzten MFA-Faktors
 * - V6.7.2: 256-Bit CSPRNG-Challenge (`random_bytes(32)`), einmalig verbraucht (DB-Replay-Sperre), TTL 5 Min
 * - V11.6.1: Ausschließlich zugelassene Signatur-Algorithmen (ES256, Ed25519, RS256) + Sign-Count-Prüfung
 */
final readonly class PasskeyService
{
    public const int CHALLENGE_BYTES = 32; // 256 Bit CSPRNG (>= 64 Bit, ASVS V6.7.2)
    public const int CHALLENGE_TTL_SECONDS = 300; // 5 Minuten
    public const int MAX_PASSKEYS_PER_USER = 20;

    private const string PURPOSE_REGISTRATION = 'registration';
    private const string PURPOSE_DISCOVERABLE_LOGIN = 'discoverable_login';
    private const string PURPOSE_SECOND_FACTOR = 'second_factor';
    private const string CHALLENGE_COOKIE_AAD = 'webauthn:challenge:v1';

    private SerializerInterface $serializer;
    private AuthenticatorAttestationResponseValidator $attestationValidator;
    private AuthenticatorAssertionResponseValidator $assertionValidator;

    public function __construct(
        private BootstrapConfig $config,
        private EntityManagerInterface $entityManager,
        private CryptoService $cryptoService,
        private TokenGenerator $tokenGenerator,
        private SettingsService $settingsService,
        private SessionService $sessionService,
        private RecoveryCodeService $recoveryCodeService,
        private RateLimiterService $rateLimiter,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
        $attestationSupportManager = new AttestationStatementSupportManager([
            new NoneAttestationStatementSupport(),
        ]);

        $this->serializer = (new WebauthnSerializerFactory($attestationSupportManager))->create();

        $algorithmManager = CoseAlgorithmManager::create()->add(
            ES256::create(),
            Ed25519::create(),
            RS256::create(),
        );

        $ceremonyFactory = new CeremonyStepManagerFactory();
        $ceremonyFactory->setAlgorithmManager($algorithmManager);
        $ceremonyFactory->setAttestationStatementSupportManager($attestationSupportManager);
        $ceremonyFactory->setCounterChecker(new ThrowExceptionIfInvalid());
        $ceremonyFactory->setAllowedOrigins($this->buildAllowedOrigins(), false);

        $this->attestationValidator = AuthenticatorAttestationResponseValidator::create($ceremonyFactory->creationCeremony());
        $this->assertionValidator = AuthenticatorAssertionResponseValidator::create($ceremonyFactory->requestCeremony());
    }

    /**
     * Erzeugt Registrierungs-Optionen inkl. 256-Bit-Challenge (TTL 5 Min, `userVerification=required`).
     */
    public function beginRegistration(User $user, ?DateTimeImmutable $now = null): PasskeyChallengeResult
    {
        if (!$user->isActive()) {
            throw new PasskeyException('Für deaktivierte Konten können keine Passkeys registriert werden.');
        }

        $existing = $this->listPasskeysForUser($user);
        if (count($existing) >= self::MAX_PASSKEYS_PER_USER) {
            throw new PasskeyException('Maximale Anzahl von 20 Passkeys pro Benutzerkonto erreicht.');
        }

        $utcNow = $this->toUtc($now);
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';

        $rpEntity = PublicKeyCredentialRpEntity::create(
            name: $appName !== '' ? $appName : 'Heartbeat Monitoring',
            id: $this->config->uiHost,
        );

        $userEntity = PublicKeyCredentialUserEntity::create(
            name: $user->getUsername(),
            id: (string) ($user->getId() ?? 0),
            displayName: $user->getUsername(),
        );

        $excludeCredentials = [];
        foreach ($existing as $passkey) {
            $record = $this->deserializeCredentialRecord($passkey->getPublicKeyCredentialSourceJson());
            $excludeCredentials[] = $record->getPublicKeyCredentialDescriptor();
        }

        $options = PublicKeyCredentialCreationOptions::create(
            rp: $rpEntity,
            user: $userEntity,
            challenge: random_bytes(self::CHALLENGE_BYTES),
            pubKeyCredParams: [
                PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES256),
                PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_EDDSA),
                PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_RS256),
            ],
            authenticatorSelection: AuthenticatorSelectionCriteria::create(
                userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
            ),
            attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            excludeCredentials: $excludeCredentials,
            timeout: 60000,
        );

        $optionsJson = $this->serializer->serialize($options, 'json');
        $challengeCookie = $this->sealChallengeCookie(
            purpose: self::PURPOSE_REGISTRATION,
            optionsJson: $optionsJson,
            userId: $user->getId(),
            utcNow: $utcNow,
        );

        return new PasskeyChallengeResult($optionsJson, $challengeCookie);
    }

    /**
     * Verifiziert die Browser-Attestation, speichert den neuen Passkey und schließt ggf. MFA-Onboarding ab.
     *
     * @return array{passkey: UserPasskey, session: CreatedSession|null, recoveryCodes: list<string>}
     */
    public function completeRegistration(
        User $user,
        UserSession $currentSession,
        string $encryptedChallengeCookie,
        string $credentialResponseJson,
        string $label,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): array {
        $utcNow = $this->toUtc($now);
        $cleanLabel = trim($label);
        if ($cleanLabel === '' || mb_strlen($cleanLabel, 'UTF-8') > 100 || preg_match('/[\x00-\x1F\x7F]/', $cleanLabel) === 1) {
            throw new PasskeyException('Bitte eine gültige Passkey-Bezeichnung (1 bis 100 Zeichen) angeben.');
        }

        $challengeState = $this->consumeChallengeCookie($encryptedChallengeCookie, self::PURPOSE_REGISTRATION, $user->getId(), $utcNow);

        /** @var PublicKeyCredentialCreationOptions $creationOptions */
        $creationOptions = $this->serializer->deserialize(
            $challengeState['options_json'],
            PublicKeyCredentialCreationOptions::class,
            'json',
        );

        $credential = $this->deserializePublicKeyCredential($credentialResponseJson);
        if (!$credential->response instanceof AuthenticatorAttestationResponse) {
            throw new PasskeyException('Ungültige WebAuthn-Registrierungsantwort.');
        }

        try {
            $credentialRecord = $this->attestationValidator->check(
                $credential->response,
                $creationOptions,
                $this->config->uiHost,
            );
        } catch (Throwable $exception) {
            $this->auditLogger->log(
                eventType: 'auth.passkey.registration_failed',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'user',
                targetId: $user->getId() !== null ? (string) $user->getId() : null,
                details: ['error_class' => $exception::class],
                occurredAt: $utcNow,
            );

            throw new PasskeyException('Passkey-Verifikation fehlgeschlagen.', 0, $exception);
        }

        $credentialIdEncoded = $this->base64UrlEncode($credentialRecord->publicKeyCredentialId);
        $existingSame = $this->entityManager->getRepository(UserPasskey::class)->findOneBy([
            'credentialId' => $credentialIdEncoded,
        ]);
        if ($existingSame instanceof UserPasskey) {
            throw new PasskeyException('Dieser Passkey ist bereits registriert.');
        }

        $serializedRecord = $this->serializer->serialize($credentialRecord, 'json');

        $wasOnboarding = $user->mustSetupMfa();
        $passkey = new UserPasskey(
            user: $user,
            credentialId: $credentialIdEncoded,
            publicKeyCredentialSourceJson: $serializedRecord,
            label: $cleanLabel,
            signCount: $credentialRecord->counter,
            createdAt: $utcNow,
        );

        $this->entityManager->persist($passkey);
        if ($wasOnboarding) {
            $user->setMustSetupMfa(false, $utcNow);
        }
        $this->entityManager->flush();

        // Beim Erst-Onboarding ggf. direkt 10 Recovery-Codes erzeugen & Session regenerieren (ASVS V7.2.4).
        $recoveryCodes = [];
        $regeneratedSession = null;
        if ($wasOnboarding) {
            if ($this->recoveryCodeService->countRemaining($user) === 0) {
                $recoveryCodes = $this->recoveryCodeService->generateForUser(
                    $user,
                    RecoveryCodeService::DEFAULT_CODE_COUNT,
                    $ipAddress,
                    $utcNow,
                );
            }
            $regeneratedSession = $this->sessionService->regenerateSession(
                $currentSession,
                $ipAddress,
                $userAgent,
                true,
                $utcNow,
            );
        }

        $this->auditLogger->log(
            eventType: 'auth.passkey.registered',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user_passkey',
            targetId: $passkey->getId() !== null ? (string) $passkey->getId() : null,
            details: ['label' => $cleanLabel, 'onboarding' => $wasOnboarding],
            occurredAt: $utcNow,
        );

        return [
            'passkey' => $passkey,
            'session' => $regeneratedSession,
            'recoveryCodes' => $recoveryCodes,
        ];
    }

    /**
     * Startet den passwortlosen Discoverable-Passkey-Login (`userVerification=required`, ASVS V6.3.3).
     */
    public function beginDiscoverableLogin(?DateTimeImmutable $now = null): PasskeyChallengeResult
    {
        $utcNow = $this->toUtc($now);
        $options = PublicKeyCredentialRequestOptions::create(
            challenge: random_bytes(self::CHALLENGE_BYTES),
            rpId: $this->config->uiHost,
            allowCredentials: [],
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: 60000,
        );

        $optionsJson = $this->serializer->serialize($options, 'json');
        $challengeCookie = $this->sealChallengeCookie(
            purpose: self::PURPOSE_DISCOVERABLE_LOGIN,
            optionsJson: $optionsJson,
            userId: null,
            utcNow: $utcNow,
        );

        return new PasskeyChallengeResult($optionsJson, $challengeCookie);
    }

    /**
     * Verifiziert einen passwortlosen Discoverable-Passkey-Login inkl. UV & Sign-Count-Prüfung.
     */
    public function completeDiscoverableLogin(
        string $encryptedChallengeCookie,
        string $credentialResponseJson,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): AuthResult {
        $utcNow = $this->toUtc($now);
        $ipBucket = 'passkey_ip:' . substr($this->cryptoService->hashLookupToken(trim($ipAddress)), 0, 32);
        $ipCheck = $this->rateLimiter->check($ipBucket, $utcNow);
        if (!$ipCheck->allowed) {
            return new AuthResult(
                status: AuthResult::STATUS_RATE_LIMITED,
                retryAfterSeconds: $ipCheck->retryAfterSeconds,
                errorMessage: 'Zu viele Anmeldeversuche. Bitte später erneut versuchen.',
            );
        }

        try {
            $challengeState = $this->consumeChallengeCookie(
                $encryptedChallengeCookie,
                self::PURPOSE_DISCOVERABLE_LOGIN,
                null,
                $utcNow,
            );
        } catch (PasskeyException $exception) {
            return new AuthResult(
                status: AuthResult::STATUS_PENDING_EXPIRED,
                errorMessage: $exception->getMessage(),
            );
        }

        return $this->verifyAssertionAndCreateSession(
            optionsJson: $challengeState['options_json'],
            credentialResponseJson: $credentialResponseJson,
            expectedUser: null,
            factorLabel: 'passkey_discoverable_uv',
            ipBucket: $ipBucket,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            utcNow: $utcNow,
        );
    }

    /**
     * Startet eine Passkey-Prüfung als 2. Faktor nach erfolgreicher Passwort-Verifikation.
     */
    public function beginSecondFactorAuth(User $user, ?DateTimeImmutable $now = null): PasskeyChallengeResult
    {
        $passkeys = $this->listPasskeysForUser($user);
        if ($passkeys === []) {
            throw new PasskeyException('Für dieses Konto sind keine Passkeys hinterlegt.');
        }

        $allowCredentials = [];
        foreach ($passkeys as $passkey) {
            $record = $this->deserializeCredentialRecord($passkey->getPublicKeyCredentialSourceJson());
            $allowCredentials[] = $record->getPublicKeyCredentialDescriptor();
        }

        $utcNow = $this->toUtc($now);
        $options = PublicKeyCredentialRequestOptions::create(
            challenge: random_bytes(self::CHALLENGE_BYTES),
            rpId: $this->config->uiHost,
            allowCredentials: $allowCredentials,
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: 60000,
        );

        $optionsJson = $this->serializer->serialize($options, 'json');
        $challengeCookie = $this->sealChallengeCookie(
            purpose: self::PURPOSE_SECOND_FACTOR,
            optionsJson: $optionsJson,
            userId: $user->getId(),
            utcNow: $utcNow,
        );

        return new PasskeyChallengeResult($optionsJson, $challengeCookie);
    }

    /**
     * Verifiziert eine Passkey-Assertion als 2. Faktor für das angegebene Benutzerkonto.
     */
    public function completeSecondFactorAuth(
        User $expectedUser,
        string $encryptedChallengeCookie,
        string $credentialResponseJson,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): AuthResult {
        $utcNow = $this->toUtc($now);
        $ipBucket = 'passkey_ip:' . substr($this->cryptoService->hashLookupToken(trim($ipAddress)), 0, 32);
        $ipCheck = $this->rateLimiter->check($ipBucket, $utcNow);
        if (!$ipCheck->allowed) {
            return new AuthResult(
                status: AuthResult::STATUS_RATE_LIMITED,
                retryAfterSeconds: $ipCheck->retryAfterSeconds,
                errorMessage: 'Zu viele Anmeldeversuche. Bitte später erneut versuchen.',
            );
        }

        try {
            $challengeState = $this->consumeChallengeCookie(
                $encryptedChallengeCookie,
                self::PURPOSE_SECOND_FACTOR,
                $expectedUser->getId(),
                $utcNow,
            );
        } catch (PasskeyException $exception) {
            return new AuthResult(
                status: AuthResult::STATUS_PENDING_EXPIRED,
                errorMessage: $exception->getMessage(),
            );
        }

        return $this->verifyAssertionAndCreateSession(
            optionsJson: $challengeState['options_json'],
            credentialResponseJson: $credentialResponseJson,
            expectedUser: $expectedUser,
            factorLabel: 'password+passkey',
            ipBucket: $ipBucket,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            utcNow: $utcNow,
        );
    }

    /**
     * Löscht einen Passkey nach Eigentums- und Letzter-MFA-Faktor-Prüfung (ASVS V6.3.3 / V6.5.6).
     */
    public function deletePasskey(
        User $actor,
        int $passkeyId,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): void {
        $passkey = $this->entityManager->find(UserPasskey::class, $passkeyId);
        if (!$passkey instanceof UserPasskey) {
            throw new PasskeyException('Passkey wurde nicht gefunden.');
        }

        $this->authorizationService->assertCanManagePasskey($actor, $passkey, $ipAddress);

        $totalPasskeys = count($this->listPasskeysForUser($actor));
        $remainingPasskeys = $totalPasskeys - 1;

        // Schutz vor Aussperrung / Verlust des letzten MFA-Faktors (ADR-05 / ASVS V6.3.3)
        if (!$actor->isTotpEnabled() && $remainingPasskeys <= 0) {
            throw new PasskeyException(
                'Der letzte verbleibende MFA-Faktor kann nicht entfernt werden. Bitte zuerst TOTP oder einen weiteren Passkey einrichten.',
            );
        }

        $utcNow = $this->toUtc($now);
        $deletedLabel = $passkey->getLabel();

        $this->entityManager->remove($passkey);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'auth.passkey.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'user_passkey',
            targetId: (string) $passkeyId,
            details: ['label' => $deletedLabel, 'remaining_passkeys' => $remainingPasskeys],
            occurredAt: $utcNow,
        );
    }

    /**
     * @return list<UserPasskey>
     */
    public function listPasskeysForUser(User $user): array
    {
        /** @var list<UserPasskey> $passkeys */
        $passkeys = $this->entityManager->getRepository(UserPasskey::class)->findBy(
            ['user' => $user],
            ['createdAt' => 'ASC'],
        );

        return $passkeys;
    }

    private function verifyAssertionAndCreateSession(
        string $optionsJson,
        string $credentialResponseJson,
        ?User $expectedUser,
        string $factorLabel,
        string $ipBucket,
        string $ipAddress,
        string $userAgent,
        DateTimeImmutable $utcNow,
    ): AuthResult {
        /** @var PublicKeyCredentialRequestOptions $requestOptions */
        $requestOptions = $this->serializer->deserialize(
            $optionsJson,
            PublicKeyCredentialRequestOptions::class,
            'json',
        );

        try {
            $credential = $this->deserializePublicKeyCredential($credentialResponseJson);
        } catch (PasskeyException) {
            return $this->recordFailedAssertion($ipBucket, $ipAddress, $expectedUser?->getId(), 'malformed_credential', $utcNow);
        }

        if (!$credential->response instanceof AuthenticatorAssertionResponse) {
            return $this->recordFailedAssertion($ipBucket, $ipAddress, $expectedUser?->getId(), 'invalid_response_type', $utcNow);
        }

        $credentialIdEncoded = $this->base64UrlEncode($credential->rawId);
        $passkey = $this->entityManager->getRepository(UserPasskey::class)->findOneBy([
            'credentialId' => $credentialIdEncoded,
        ]);

        if (!$passkey instanceof UserPasskey) {
            return $this->recordFailedAssertion($ipBucket, $ipAddress, $expectedUser?->getId(), 'unknown_credential', $utcNow);
        }

        $owner = $passkey->getUser();
        if (!$owner->isActive()) {
            return $this->recordFailedAssertion($ipBucket, $ipAddress, $owner->getId(), 'inactive_user', $utcNow);
        }

        if ($expectedUser instanceof User && $owner->getId() !== $expectedUser->getId()) {
            return $this->recordFailedAssertion($ipBucket, $ipAddress, $expectedUser->getId(), 'credential_owner_mismatch', $utcNow);
        }

        $credentialRecord = $this->deserializeCredentialRecord($passkey->getPublicKeyCredentialSourceJson());
        $userHandle = $credential->response->userHandle ?? (string) ($owner->getId() ?? 0);

        try {
            $updatedRecord = $this->assertionValidator->check(
                $credentialRecord,
                $credential->response,
                $requestOptions,
                $this->config->uiHost,
                $userHandle,
            );
        } catch (Throwable $exception) {
            return $this->recordFailedAssertion(
                $ipBucket,
                $ipAddress,
                $owner->getId(),
                $exception::class,
                $utcNow,
            );
        }

        // Sign-Count & aktualisierten CredentialRecord persistieren.
        $passkey->recordUsage(
            newSignCount: $updatedRecord->counter,
            updatedCredentialSourceJson: $this->serializer->serialize($updatedRecord, 'json'),
            usedAt: $utcNow,
        );
        $this->entityManager->flush();

        $createdSession = $this->sessionService->createSession($owner, $ipAddress, $userAgent, true, $utcNow);

        $this->auditLogger->log(
            eventType: 'auth.login.success',
            severity: AuditSeverity::Info,
            actorUserId: $owner->getId(),
            ipAddress: $ipAddress,
            targetType: 'user_passkey',
            targetId: $passkey->getId() !== null ? (string) $passkey->getId() : null,
            details: ['factor' => $factorLabel, 'sign_count' => $updatedRecord->counter],
            occurredAt: $utcNow,
        );

        return new AuthResult(
            status: AuthResult::STATUS_AUTHENTICATED,
            createdSession: $createdSession,
            factorUsed: $factorLabel,
        );
    }

    private function recordFailedAssertion(
        string $ipBucket,
        string $ipAddress,
        ?int $actorUserId,
        string $reason,
        DateTimeImmutable $utcNow,
    ): AuthResult {
        $ipRes = $this->rateLimiter->consume(
            $ipBucket,
            AuthService::IP_MAX_FAILURES_PER_WINDOW,
            AuthService::IP_WINDOW_SECONDS,
            null,
            $utcNow,
        );

        $this->auditLogger->log(
            eventType: 'auth.passkey.failed',
            severity: AuditSeverity::Warning,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'auth',
            targetId: 'webauthn',
            details: ['reason' => $reason],
            occurredAt: $utcNow,
        );

        if (!$ipRes->allowed) {
            return new AuthResult(
                status: AuthResult::STATUS_RATE_LIMITED,
                retryAfterSeconds: $ipRes->retryAfterSeconds,
                errorMessage: 'Zu viele fehlgeschlagene Passkey-Versuche. Bitte später erneut versuchen.',
            );
        }

        return new AuthResult(
            status: AuthResult::STATUS_INVALID_MFA,
            errorMessage: 'Passkey-Anmeldung fehlgeschlagen.',
        );
    }

    private function sealChallengeCookie(
        string $purpose,
        string $optionsJson,
        ?int $userId,
        DateTimeImmutable $utcNow,
    ): string {
        $payload = json_encode([
            'cid' => $this->tokenGenerator->generateHexToken(16),
            'purpose' => $purpose,
            'uid' => $userId,
            'exp' => $utcNow->getTimestamp() + self::CHALLENGE_TTL_SECONDS,
            'options_json' => $optionsJson,
        ], JSON_UNESCAPED_SLASHES);

        return $this->cryptoService->encrypt($payload !== false ? $payload : '{}', self::CHALLENGE_COOKIE_AAD);
    }

    /**
     * Entschlüsselt, prüft Ablaufzeit & Zweck und markiert die Challenge atomar als einmalig verbraucht.
     *
     * @return array{cid: string, options_json: string}
     */
    private function consumeChallengeCookie(
        string $encryptedChallengeCookie,
        string $expectedPurpose,
        ?int $expectedUserId,
        DateTimeImmutable $utcNow,
    ): array {
        if (trim($encryptedChallengeCookie) === '') {
            throw new PasskeyException('Fehlende oder abgelaufene WebAuthn-Challenge.');
        }

        try {
            $raw = $this->cryptoService->decrypt($encryptedChallengeCookie, self::CHALLENGE_COOKIE_AAD);
        } catch (CryptoException) {
            throw new PasskeyException('Ungültige WebAuthn-Challenge.');
        }

        /** @var mixed $decoded */
        $decoded = json_decode($raw, true);
        if (
            !is_array($decoded)
            || !is_string($decoded['cid'] ?? null)
            || !is_string($decoded['purpose'] ?? null)
            || !is_int($decoded['exp'] ?? null)
            || !is_string($decoded['options_json'] ?? null)
        ) {
            throw new PasskeyException('Beschädigte WebAuthn-Challenge.');
        }

        if ($decoded['purpose'] !== $expectedPurpose) {
            throw new PasskeyException('WebAuthn-Challenge passt nicht zur angeforderten Zeremonie.');
        }

        if ($expectedUserId !== null && ($decoded['uid'] ?? null) !== $expectedUserId) {
            throw new PasskeyException('WebAuthn-Challenge ist nicht an dieses Benutzerkonto gebunden.');
        }

        if ($decoded['exp'] < $utcNow->getTimestamp()) {
            throw new PasskeyException('WebAuthn-Challenge ist abgelaufen (TTL 5 Minuten).');
        }

        // Serverseitige Einmalverwendung: Dieselbe Challenge darf niemals zweimal eingelöst werden!
        $replayBucket = 'webauthn_cid:' . $decoded['cid'];
        $consumeResult = $this->rateLimiter->consume(
            $replayBucket,
            maxAttempts: 1,
            windowSeconds: self::CHALLENGE_TTL_SECONDS + 60,
            lockSeconds: self::CHALLENGE_TTL_SECONDS + 60,
            now: $utcNow,
        );
        if (!$consumeResult->allowed) {
            throw new PasskeyException('WebAuthn-Challenge wurde bereits verwendet.');
        }

        return [
            'cid' => $decoded['cid'],
            'options_json' => $decoded['options_json'],
        ];
    }

    private function deserializePublicKeyCredential(string $json): PublicKeyCredential
    {
        try {
            /** @var PublicKeyCredential $credential */
            $credential = $this->serializer->deserialize($json, PublicKeyCredential::class, 'json');

            return $credential;
        } catch (Throwable $exception) {
            throw new PasskeyException('WebAuthn-Antwort konnte nicht verarbeitet werden.', 0, $exception);
        }
    }

    private function deserializeCredentialRecord(string $json): CredentialRecord
    {
        /** @var CredentialRecord $record */
        $record = $this->serializer->deserialize($json, CredentialRecord::class, 'json');

        return $record;
    }

    /**
     * @return list<string>
     */
    private function buildAllowedOrigins(): array
    {
        $origins = ['https://' . $this->config->uiHost];
        if (!$this->config->isProduction() && !$this->config->requireHttps) {
            $origins[] = 'http://' . $this->config->uiHost;
        }

        return $origins;
    }

    private function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
