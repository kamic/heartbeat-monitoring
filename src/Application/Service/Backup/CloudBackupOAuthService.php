<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\CloudBackupTarget;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\CloudBackupProvider;
use App\Infrastructure\CloudBackup\CloudBackupException;
use App\Infrastructure\CloudBackup\DropboxBackupAdapter;
use App\Infrastructure\CloudBackup\GoogleDriveBackupAdapter;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use JsonException;

/**
 * In-App-OAuth2-Connect-Service für Google Drive (`drive.file`) und Dropbox (E-017).
 *
 * Sicherheitskontrollen (OWASP ASVS 5.0.0 L2):
 * - V3.5.1 / V4.1.2: 256-Bit-CSPRNG-`state`-Token mit 10-Minuten-TTL, User-Bindung & Single-Use
 * - V8.2.1: Strikte Admin-Autorisierung vor Start und Callback
 * - V13.2.4: Token-Exchange ausschließlich gegen fest erlaubte Provider-Hosts über `SafeHttpClientInterface`
 */
final readonly class CloudBackupOAuthService
{
    public const int STATE_TTL_SECONDS = 600;
    private const string STATE_SETTING_PREFIX = 'cloud_backup.oauth_state.';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private CloudBackupService $cloudBackupService,
        private CryptoService $cryptoService,
        private TokenGenerator $tokenGenerator,
        private SafeHttpClientInterface $httpClient,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Erzeugt die Provider-Autorisierungs-URL und speichert den kurzlebigen CSRF-`state`.
     */
    public function startAuthorization(
        User $actor,
        int $targetId,
        string $redirectUri,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): string {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.oauth_start', $ipAddress);

        $target = $this->entityManager->find(CloudBackupTarget::class, $targetId);
        if (!$target instanceof CloudBackupTarget) {
            throw new BackupValidationException(['Cloud-Backup-Ziel wurde nicht gefunden.']);
        }

        $provider = $target->getProvider();
        if (!$provider->supportsOAuth()) {
            throw new BackupValidationException(['Dieser Cloud-Provider unterstützt keinen OAuth2-Connect-Flow.']);
        }

        $config = $this->cloudBackupService->decryptTargetConfig($target);
        $clientId = is_string($config['client_id'] ?? null) ? trim($config['client_id']) : '';
        $clientSecret = is_string($config['client_secret'] ?? null) ? trim($config['client_secret']) : '';
        if ($clientId === '' || $clientSecret === '') {
            throw new BackupValidationException(['Bitte zuerst Client-ID und Client-Secret beim Ziel speichern.']);
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $state = $this->tokenGenerator->generateHexToken(32);

        $statePayload = [
            'state' => $state,
            'target_id' => $targetId,
            'provider' => $provider->value,
            'user_id' => $actor->getId() ?? 0,
            'expires_at' => $utcNow->getTimestamp() + self::STATE_TTL_SECONDS,
        ];

        try {
            $stateJson = json_encode($statePayload, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new CloudBackupException('OAuth2-State konnte nicht serialisiert werden.');
        }

        $this->settingsService->set($this->stateKey($actor), $stateJson, true);

        if ($provider === CloudBackupProvider::GoogleDrive) {
            return GoogleDriveBackupAdapter::OAUTH_AUTH_URL . '?' . http_build_query([
                'client_id' => $clientId,
                'redirect_uri' => $redirectUri,
                'response_type' => 'code',
                'scope' => GoogleDriveBackupAdapter::OAUTH_SCOPE,
                'access_type' => 'offline',
                'prompt' => 'consent',
                'state' => $state,
            ]);
        }

        return DropboxBackupAdapter::OAUTH_AUTH_URL . '?' . http_build_query([
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'token_access_type' => 'offline',
            'state' => $state,
        ]);
    }

    /**
     * Verarbeitet den OAuth2-Callback, prüft `state`, tauscht `code` gegen `refresh_token`
     * und speichert diesen verschlüsselt beim Ziel.
     */
    public function handleCallback(
        User $actor,
        CloudBackupProvider $provider,
        ?string $code,
        ?string $state,
        ?string $oauthError,
        string $redirectUri,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): CloudBackupTarget {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.oauth_callback', $ipAddress);

        $settingKey = $this->stateKey($actor);
        $rawState = $this->settingsService->get($settingKey);
        // Single-Use: State sofort ungültig machen (ASVS V3.5.1)
        $this->settingsService->set($settingKey, null);

        if (is_string($oauthError) && trim($oauthError) !== '') {
            throw new CloudBackupException('OAuth2-Freigabe wurde beim Provider abgebrochen oder verweigert.');
        }

        if (!is_string($rawState) || $rawState === '' || !is_string($state) || $state === '' || !is_string($code) || trim($code) === '') {
            throw new CloudBackupException('Ungültiger oder abgelaufener OAuth2-Status. Bitte Verbindungsvorgang neu starten.');
        }

        try {
            $stored = json_decode($rawState, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new CloudBackupException('Gespeicherter OAuth2-Status ist ungültig.');
        }

        if (!is_array($stored)) {
            throw new CloudBackupException('Gespeicherter OAuth2-Status ist ungültig.');
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $expectedState = is_string($stored['state'] ?? null) ? $stored['state'] : '';
        $storedProvider = is_string($stored['provider'] ?? null) ? $stored['provider'] : '';
        $storedUserId = is_int($stored['user_id'] ?? null) ? $stored['user_id'] : 0;
        $expiresAt = is_int($stored['expires_at'] ?? null) ? $stored['expires_at'] : 0;
        $targetId = is_int($stored['target_id'] ?? null) ? $stored['target_id'] : 0;

        if (
            $expectedState === ''
            || !hash_equals($expectedState, $state)
            || $storedProvider !== $provider->value
            || $storedUserId !== ($actor->getId() ?? -1)
            || $utcNow->getTimestamp() > $expiresAt
        ) {
            throw new CloudBackupException('OAuth2-CSRF-State ungültig oder abgelaufen. Bitte erneut verbinden.');
        }

        $target = $this->entityManager->find(CloudBackupTarget::class, $targetId);
        if (!$target instanceof CloudBackupTarget || $target->getProvider() !== $provider) {
            throw new CloudBackupException('Zugehöriges Cloud-Backup-Ziel nicht mehr vorhanden.');
        }

        $config = $this->cloudBackupService->decryptTargetConfig($target);
        $clientId = is_string($config['client_id'] ?? null) ? trim($config['client_id']) : '';
        $clientSecret = is_string($config['client_secret'] ?? null) ? trim($config['client_secret']) : '';
        if ($clientId === '' || $clientSecret === '') {
            throw new CloudBackupException('Client-ID oder Client-Secret fehlen am Ziel.');
        }

        $refreshToken = $this->exchangeCodeForRefreshToken(
            provider: $provider,
            code: trim($code),
            clientId: $clientId,
            clientSecret: $clientSecret,
            redirectUri: $redirectUri,
        );

        $config['refresh_token'] = $refreshToken;
        try {
            $configJson = json_encode($config, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            throw new CloudBackupException('Aktualisierte OAuth2-Konfiguration konnte nicht serialisiert werden.');
        }

        $target->setConfigEnc(
            $this->cryptoService->encrypt($configJson, CloudBackupTarget::buildConfigAad($provider)),
            $utcNow,
        );
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'backup.cloud.oauth_connected',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'cloud_backup_target',
            targetId: (string) $targetId,
            details: ['provider' => $provider->value],
            occurredAt: $utcNow,
        );

        return $target;
    }

    private function exchangeCodeForRefreshToken(
        CloudBackupProvider $provider,
        string $code,
        string $clientId,
        string $clientSecret,
        string $redirectUri,
    ): string {
        $tokenUrl = $provider === CloudBackupProvider::GoogleDrive
            ? GoogleDriveBackupAdapter::OAUTH_TOKEN_URL
            : DropboxBackupAdapter::OAUTH_TOKEN_URL;
        $allowedHosts = $provider === CloudBackupProvider::GoogleDrive
            ? ['oauth2.googleapis.com']
            : ['api.dropboxapi.com'];

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: $tokenUrl,
                headers: ['Content-Type' => 'application/x-www-form-urlencoded; charset=UTF-8'],
                body: http_build_query([
                    'code' => $code,
                    'client_id' => $clientId,
                    'client_secret' => $clientSecret,
                    'redirect_uri' => $redirectUri,
                    'grant_type' => 'authorization_code',
                ]),
                allowedHosts: $allowedHosts,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('OAuth2 Token-Austausch fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'OAuth2 Token-Austausch abgelehnt (HTTP %d). Prüfe Client-Secret und Redirect-URI.',
                $response->statusCode,
            ));
        }

        try {
            $data = json_decode($response->body, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new CloudBackupException('OAuth2 Token-Antwort enthielt kein gültiges JSON.');
        }

        $refreshToken = is_array($data) && is_string($data['refresh_token'] ?? null)
            ? trim($data['refresh_token'])
            : '';
        if ($refreshToken === '') {
            throw new CloudBackupException(
                'Der Provider hat keinen Refresh-Token zurückgegeben. Bei Google ggf. vorher App-Zugriff widerrufen und erneut verbinden.',
            );
        }

        return $refreshToken;
    }

    private function stateKey(User $actor): string
    {
        return self::STATE_SETTING_PREFIX . (string) ($actor->getId() ?? 0);
    }
}
