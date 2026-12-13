<?php

declare(strict_types=1);

namespace App\Tests\Integration\Backup;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\CloudBackupOAuthService;
use App\Application\Service\Backup\CloudBackupService;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\SettingsService;
use App\Application\Service\SessionService;
use App\Bootstrap\ContainerFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\CloudBackupTarget;
use App\Domain\Entity\User;
use App\Domain\Enum\CloudBackupProvider;
use App\Domain\Enum\UserRole;
use App\Http\Controller\AdminBackupController;
use App\Http\Middleware\SessionMiddleware;
use App\Infrastructure\CloudBackup\CloudBackupAdapterRegistry;
use App\Infrastructure\CloudBackup\CloudBackupException;
use App\Infrastructure\CloudBackup\CloudBackupFile;
use App\Infrastructure\CloudBackup\CloudBackupStorageAdapterInterface;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\ValidatedTarget;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;

final class CloudBackupIntegrationTest extends TestCase
{
    private const string MASTER_KEY_A = '5555555555555555555555555555555555555555555555555555555555555555';
    private const string MASTER_KEY_B = '6666666666666666666666666666666666666666666666666666666666666666';

    private string $rootDir;
    private EntityManagerInterface $em;
    private CryptoService $crypto;
    private SettingsService $settingsService;
    private BackupService $backupService;
    private AuthorizationService $auth;
    private AuditLogger $auditLogger;
    private User $admin;

    protected function setUp(): void
    {
        $this->rootDir = dirname(__DIR__, 3);
        $config = $this->createConfig(self::MASTER_KEY_A);
        $container = ContainerFactory::create($config);

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        $this->em = $em;
        MigrationRunnerFactory::migrate($this->em, $this->rootDir . '/migrations', 'latest');

        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);
        $this->crypto = $crypto;

        /** @var SettingsService $settingsService */
        $settingsService = $container->get(SettingsService::class);
        $this->settingsService = $settingsService;

        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);
        $this->auditLogger = $auditLogger;

        /** @var AuthorizationService $auth */
        $auth = $container->get(AuthorizationService::class);
        $this->auth = $auth;

        $this->backupService = new BackupService(
            entityManager: $this->em,
            cryptoService: $this->crypto,
            authorizationService: $this->auth,
            auditLogger: $this->auditLogger,
            kdfOpsLimit: 2,
            kdfMemLimit: 8_388_608,
        );

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $now = new DateTimeImmutable('2026-12-13T10:00:00Z', new DateTimeZone('UTC'));
        $this->admin = new User(
            username: 'cloud-admin',
            email: 'admin@example.test',
            passwordHash: $passwordService->hash('SecretPass123456!'),
            role: UserRole::Admin,
            now: $now,
        );
        $this->em->persist($this->admin);
        $this->em->flush();
    }

    public function testMultiTargetRunIsolatesFailuresRotatesAndPersistsStatus(): void
    {
        $googleAdapter = new InMemoryCloudAdapter(CloudBackupProvider::GoogleDrive, [
            new CloudBackupFile('old_1', 'heartbeat-backup-20261210-030000Z.hbbak', 100, new DateTimeImmutable('2026-12-10T03:00:00Z')),
            new CloudBackupFile('old_2', 'heartbeat-backup-20261211-030000Z.hbbak', 100, new DateTimeImmutable('2026-12-11T03:00:00Z')),
        ]);
        $s3Adapter = new InMemoryCloudAdapter(CloudBackupProvider::S3, [], shouldFailUpload: true);

        $service = $this->createService([$googleAdapter, $s3Adapter]);

        $service->saveSettings($this->admin, [
            'cloud_backup_enabled' => '1',
            'cloud_backup_schedule' => 'daily',
            'cloud_backup_weekday' => '7',
            'cloud_backup_time' => '03:00',
            'cloud_backup_notify_on_failure' => '0',
            'cloud_backup_passphrase' => 'SuperGeheimeBackupPass123!',
            'cloud_backup_passphrase_confirm' => 'SuperGeheimeBackupPass123!',
        ], '127.0.0.1');

        $gdTarget = $service->saveTarget($this->admin, null, [
            'name' => 'Mein Google Drive',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '2',
            'client_id' => 'gd_client',
            'client_secret' => 'gd_secret',
            'refresh_token' => 'gd_refresh',
        ], '127.0.0.1');

        $s3Target = $service->saveTarget($this->admin, null, [
            'name' => 'Defektes S3',
            'provider' => 's3',
            'is_enabled' => '1',
            'retention_count' => '5',
            'endpoint' => 'https://s3.eu-central-1.amazonaws.com',
            'region' => 'eu-central-1',
            'bucket' => 'hb-backups',
            'access_key_id' => 'AKIA123',
            'secret_access_key' => 'SECRET123',
        ], '127.0.0.1');

        $runAt = new DateTimeImmutable('2026-12-13T03:05:00Z', new DateTimeZone('UTC'));
        $result = $service->runManualBackup($this->admin, '127.0.0.1', $runAt);

        self::assertSame(1, $result->succeededTargets);
        self::assertSame(1, $result->failedTargets);
        self::assertSame(1, $result->deletedOldCount);
        self::assertSame(['old_1'], $googleAdapter->deletedIds);

        $this->em->refresh($gdTarget);
        $this->em->refresh($s3Target);
        self::assertSame('ok', $gdTarget->getLastStatus());
        self::assertSame('error', $s3Target->getLastStatus());
        self::assertNotNull($s3Target->getLastError());

        // Redigierte View enthält keine Klartext-Secrets
        $views = $service->listTargets($this->admin, '127.0.0.1');
        self::assertCount(2, $views);
        self::assertIsArray($views[0]['config']);
        self::assertArrayNotHasKey('client_secret', $views[0]['config']);
        self::assertArrayNotHasKey('refresh_token', $views[0]['config']);
        self::assertTrue($views[0]['config']['has_refresh_token']);
    }

    public function testScheduledCronRunExecutesOncePerSlot(): void
    {
        $googleAdapter = new InMemoryCloudAdapter(CloudBackupProvider::GoogleDrive);
        $service = $this->createService([$googleAdapter]);

        $this->settingsService->set(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna');
        $service->saveSettings($this->admin, [
            'cloud_backup_enabled' => '1',
            'cloud_backup_schedule' => 'daily',
            'cloud_backup_weekday' => '7',
            'cloud_backup_time' => '03:00',
            'cloud_backup_notify_on_failure' => '0',
            'cloud_backup_passphrase' => 'SuperGeheimeBackupPass123!',
            'cloud_backup_passphrase_confirm' => 'SuperGeheimeBackupPass123!',
        ], '127.0.0.1');

        $service->saveTarget($this->admin, null, [
            'name' => 'GD',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '7',
            'client_id' => 'cid',
            'client_secret' => 'csec',
            'refresh_token' => 'rt',
        ], '127.0.0.1');

        // 01:30 UTC = 02:30 Europe/Vienna (noch nicht fällig)
        $before = $service->runIfDue(new DateTimeImmutable('2026-12-13T01:30:00Z', new DateTimeZone('UTC')));
        self::assertFalse($before->executed);
        self::assertSame('not_due', $before->skippedReason);

        // 02:05 UTC = 03:05 Europe/Vienna (fällig)
        $due = $service->runIfDue(new DateTimeImmutable('2026-12-13T02:05:00Z', new DateTimeZone('UTC')));
        self::assertTrue($due->executed);
        self::assertSame(1, $due->succeededTargets);
        self::assertFalse($due->failed);

        // Zweiter Lauf am selben Tag wird übersprungen
        $duplicate = $service->runIfDue(new DateTimeImmutable('2026-12-13T02:10:00Z', new DateTimeZone('UTC')));
        self::assertFalse($duplicate->executed);
        self::assertSame('not_due', $duplicate->skippedReason);
    }

    public function testOAuthFlowValidatesStateAndStoresRefreshToken(): void
    {
        $service = $this->createService([new InMemoryCloudAdapter(CloudBackupProvider::GoogleDrive)]);
        $target = $service->saveTarget($this->admin, null, [
            'name' => 'GD OAuth',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '14',
            'client_id' => 'gd_cid',
            'client_secret' => 'gd_sec',
        ], '127.0.0.1');

        $fakeHttp = new class implements SafeHttpClientInterface {
            public function validateUrl(string $url, ?array $allowedHosts = null): ValidatedTarget
            {
                return new ValidatedTarget($url, 'oauth2.googleapis.com', 443, '142.250.185.10', ['142.250.185.10']);
            }

            public function request(string $method, string $url, array $headers = [], ?string $body = null, ?array $allowedHosts = null, int $connectTimeoutSeconds = 3, int $timeoutSeconds = 5): HttpResponse
            {
                return new HttpResponse(200, '{"access_token":"at_1","refresh_token":"rt_fresh_123"}');
            }

            public function get(string $url, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('GET', $url);
            }

            public function postJson(string $url, array $payload, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('POST', $url);
            }

            public function postForm(string $url, array $fields, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('POST', $url);
            }
        };

        $oauth = new CloudBackupOAuthService(
            entityManager: $this->em,
            settingsService: $this->settingsService,
            cloudBackupService: $service,
            cryptoService: $this->crypto,
            tokenGenerator: new TokenGenerator(),
            httpClient: $fakeHttp,
            authorizationService: $this->auth,
            auditLogger: $this->auditLogger,
        );

        $now = new DateTimeImmutable('2026-12-13T12:00:00Z', new DateTimeZone('UTC'));
        $redirectUri = 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/callback';
        $authUrl = $oauth->startAuthorization($this->admin, $target->getId() ?? 0, $redirectUri, '127.0.0.1', $now);

        self::assertStringContainsString('accounts.google.com', $authUrl);
        self::assertStringContainsString('drive.file', $authUrl);

        parse_str((string) parse_url($authUrl, PHP_URL_QUERY), $query);
        $state = is_string($query['state'] ?? null) ? $query['state'] : '';
        self::assertNotSame('', $state);

        $connectedTarget = $oauth->handleCallback(
            actor: $this->admin,
            provider: CloudBackupProvider::GoogleDrive,
            code: 'auth_code_xyz',
            state: $state,
            oauthError: null,
            redirectUri: $redirectUri,
            ipAddress: '127.0.0.1',
            now: $now->modify('+30 seconds'),
        );

        $decrypted = $service->decryptTargetConfig($connectedTarget);
        self::assertSame('rt_fresh_123', $decrypted['refresh_token'] ?? null);

        // Replay desselben State muss fehlschlagen (Single-Use)
        $this->expectException(CloudBackupException::class);
        $oauth->handleCallback(
            actor: $this->admin,
            provider: CloudBackupProvider::GoogleDrive,
            code: 'auth_code_xyz',
            state: $state,
            oauthError: null,
            redirectUri: $redirectUri,
            ipAddress: '127.0.0.1',
            now: $now->modify('+40 seconds'),
        );
    }

    public function testBackupAndRestoreReEncryptsCloudBackupTargetsWithNewMasterKey(): void
    {
        $service = $this->createService([new InMemoryCloudAdapter(CloudBackupProvider::WebDav)]);
        $service->saveTarget($this->admin, null, [
            'name' => 'Nextcloud',
            'provider' => 'webdav',
            'is_enabled' => '1',
            'retention_count' => '10',
            'url' => 'https://cloud.example.com/dav',
            'username' => 'nc_user',
            'password' => 'nc_super_secret',
        ], '127.0.0.1');

        $archive = $this->backupService->createEncryptedBackup(
            actor: $this->admin,
            backupPassword: 'ArchivePassword1234!',
            backupPasswordConfirm: 'ArchivePassword1234!',
            ipAddress: '127.0.0.1',
        );

        // Restore in frische DB mit neuem APP_MASTER_KEY
        $newConfig = $this->createConfig(self::MASTER_KEY_B);
        $newContainer = ContainerFactory::create($newConfig);
        /** @var EntityManagerInterface $newEm */
        $newEm = $newContainer->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($newEm, $this->rootDir . '/migrations', 'latest');

        /** @var RestoreService $newRestore */
        $newRestore = $newContainer->get(RestoreService::class);
        /** @var CryptoService $newCrypto */
        $newCrypto = $newContainer->get(CryptoService::class);

        $newRestore->restoreDuringSetup($archive->content, $archive->filename, 'ArchivePassword1234!', false, '127.0.0.1');

        $restored = $newEm->getRepository(CloudBackupTarget::class)->findOneBy(['name' => 'Nextcloud']);
        self::assertInstanceOf(CloudBackupTarget::class, $restored);
        $plainJson = $newCrypto->decrypt($restored->getConfigEnc(), CloudBackupTarget::buildConfigAad(CloudBackupProvider::WebDav));
        self::assertStringContainsString('nc_super_secret', $plainJson);
    }

    public function testSaveTargetRejectsLocalhostAndHttpSsrfUrls(): void
    {
        $service = $this->createService([new InMemoryCloudAdapter(CloudBackupProvider::WebDav)]);

        $this->expectException(BackupValidationException::class);
        $service->saveTarget($this->admin, null, [
            'name' => 'SSRF',
            'provider' => 'webdav',
            'is_enabled' => '1',
            'retention_count' => '5',
            'url' => 'https://127.0.0.1/dav',
            'username' => 'u',
            'password' => 'p',
        ], '127.0.0.1');
    }

    public function testSaveTargetUpdatePreservesExistingSecretsAndRotatesWhenProvided(): void
    {
        $service = $this->createService([new InMemoryCloudAdapter(CloudBackupProvider::GoogleDrive)]);

        $created = $service->saveTarget($this->admin, null, [
            'name' => 'Google Drive Alt',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '10',
            'client_id' => 'gd-client-1',
            'client_secret' => 'initial_gd_secret_123',
            'refresh_token' => 'initial_gd_refresh_456',
            'folder_name' => 'Heartbeat-Backups',
            'folder_id' => 'folder_old_123',
        ], '127.0.0.1');

        $targetId = $created->getId();
        self::assertNotNull($targetId);

        // Update mit leeren Secret-Feldern und versuchtem Provider-Wechsel
        $updated = $service->saveTarget($this->admin, $targetId, [
            'name' => 'Google Drive Neu',
            'provider' => 's3',
            'is_enabled' => '0',
            'retention_count' => '21',
            'client_id' => 'gd-client-2',
            'client_secret' => '',
            'refresh_token' => '',
            'folder_name' => 'Heartbeat-Backups-Neu',
            'folder_id' => 'folder_new_456',
        ], '127.0.0.1');

        self::assertSame($targetId, $updated->getId());
        self::assertSame('Google Drive Neu', $updated->getName());
        self::assertSame(CloudBackupProvider::GoogleDrive, $updated->getProvider());
        self::assertFalse($updated->isEnabled());
        self::assertSame(21, $updated->getRetentionCount());

        $decrypted = $service->decryptTargetConfig($updated);
        self::assertSame('gd-client-2', $decrypted['client_id']);
        self::assertSame('initial_gd_secret_123', $decrypted['client_secret']);
        self::assertSame('initial_gd_refresh_456', $decrypted['refresh_token']);
        self::assertSame('Heartbeat-Backups-Neu', $decrypted['folder_name']);
        self::assertSame('folder_new_456', $decrypted['folder_id']);

        // Redacted View liefert nicht-geheime Felder & Flags, aber keine Klartext-Secrets
        $listed = $service->listTargets($this->admin, '127.0.0.1');
        self::assertCount(1, $listed);
        self::assertSame('gd-client-2', $listed[0]['config']['client_id']);
        self::assertSame('Heartbeat-Backups-Neu', $listed[0]['config']['folder_name']);
        self::assertSame('folder_new_456', $listed[0]['config']['folder_id']);
        self::assertTrue($listed[0]['config']['has_client_secret']);
        self::assertTrue($listed[0]['config']['has_refresh_token']);
        self::assertArrayNotHasKey('client_secret', $listed[0]['config']);
        self::assertArrayNotHasKey('refresh_token', $listed[0]['config']);

        // Gezielte Secret-Rotation
        $rotated = $service->saveTarget($this->admin, $targetId, [
            'name' => 'Google Drive Neu',
            'is_enabled' => '1',
            'retention_count' => '21',
            'client_id' => 'gd-client-2',
            'client_secret' => 'rotated_gd_secret_789',
            'refresh_token' => '',
            'folder_name' => 'Heartbeat-Backups-Neu',
            'folder_id' => 'folder_new_456',
        ], '127.0.0.1');

        $decryptedAfterRotation = $service->decryptTargetConfig($rotated);
        self::assertSame('rotated_gd_secret_789', $decryptedAfterRotation['client_secret']);
        self::assertSame('initial_gd_refresh_456', $decryptedAfterRotation['refresh_token']);

        // Ungültiger Ordnername mit Schrägstrich wird abgewiesen
        $this->expectException(\App\Application\Service\Backup\BackupValidationException::class);
        $service->saveTarget($this->admin, $targetId, [
            'name' => 'Google Drive Neu',
            'is_enabled' => '1',
            'retention_count' => '21',
            'client_id' => 'gd-client-2',
            'folder_name' => 'Pfad/NichtErlaubt',
        ], '127.0.0.1');
    }

    public function testOAuthCallbackIncludesSanitizedProviderErrorDetails(): void
    {
        $service = $this->createService([new InMemoryCloudAdapter(CloudBackupProvider::GoogleDrive)]);
        $target = $service->saveTarget($this->admin, null, [
            'name' => 'GD Error Test',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '7',
            'client_id' => 'gd_cid',
            'client_secret' => 'gd_sec',
        ], '127.0.0.1');

        $errorHttp = new class implements SafeHttpClientInterface {
            public function validateUrl(string $url, ?array $allowedHosts = null): ValidatedTarget
            {
                return new ValidatedTarget($url, 'oauth2.googleapis.com', 443, '142.250.185.10', ['142.250.185.10']);
            }

            public function request(string $method, string $url, array $headers = [], ?string $body = null, ?array $allowedHosts = null, int $connectTimeoutSeconds = 3, int $timeoutSeconds = 5): HttpResponse
            {
                return new HttpResponse(400, '{"error":"redirect_uri_mismatch","error_description":"Bad redirect URI"}');
            }

            public function get(string $url, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('GET', $url);
            }

            public function postJson(string $url, array $payload, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('POST', $url);
            }

            public function postForm(string $url, array $fields, array $headers = [], ?array $allowedHosts = null): HttpResponse
            {
                return $this->request('POST', $url);
            }
        };

        $oauth = new CloudBackupOAuthService(
            entityManager: $this->em,
            settingsService: $this->settingsService,
            cloudBackupService: $service,
            cryptoService: $this->crypto,
            tokenGenerator: new TokenGenerator(),
            httpClient: $errorHttp,
            authorizationService: $this->auth,
            auditLogger: $this->auditLogger,
        );

        $redirectUri = 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/callback';

        // 1) Provider-Callback-Fehler
        try {
            $oauth->handleCallback(
                actor: $this->admin,
                provider: CloudBackupProvider::GoogleDrive,
                code: null,
                state: null,
                oauthError: 'access_denied',
                redirectUri: $redirectUri,
                ipAddress: '127.0.0.1',
                oauthErrorDescription: "User\r\ndenied access",
            );
            self::fail('CloudBackupException erwartet.');
        } catch (CloudBackupException $e) {
            self::assertStringContainsString('access_denied', $e->getMessage());
            self::assertStringContainsString('User denied access', $e->getMessage());
        }

        // 2) Token-Exchange HTTP 400 mit JSON-Fehlercode
        $now = new DateTimeImmutable('2026-12-13T12:00:00Z', new DateTimeZone('UTC'));
        $authUrl = $oauth->startAuthorization($this->admin, $target->getId() ?? 0, $redirectUri, '127.0.0.1', $now);
        parse_str((string) parse_url($authUrl, PHP_URL_QUERY), $query);
        $state = is_string($query['state'] ?? null) ? $query['state'] : '';

        try {
            $oauth->handleCallback(
                actor: $this->admin,
                provider: CloudBackupProvider::GoogleDrive,
                code: 'auth_code_bad',
                state: $state,
                oauthError: null,
                redirectUri: $redirectUri,
                ipAddress: '127.0.0.1',
                now: $now->modify('+10 seconds'),
            );
            self::fail('CloudBackupException erwartet.');
        } catch (CloudBackupException $e) {
            self::assertStringContainsString('HTTP 400', $e->getMessage());
            self::assertStringContainsString('redirect_uri_mismatch', $e->getMessage());
            self::assertStringContainsString('Bad redirect URI', $e->getMessage());
        }
    }

    public function testAdminBackupControllerOAuthStartAndSameSiteHop(): void
    {
        $config = $this->createConfig(self::MASTER_KEY_A);
        $container = ContainerFactory::create($config);

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $this->rootDir . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $now = new DateTimeImmutable('2026-12-13T10:00:00Z', new DateTimeZone('UTC'));
        $admin = new User(
            username: 'admin-oauth',
            email: 'admin-oauth@example.test',
            passwordHash: $passwordService->hash('VeryStrongPassword123!'),
            role: UserRole::Admin,
            now: $now,
        );
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User(
            username: 'viewer-oauth',
            email: 'viewer-oauth@example.test',
            passwordHash: $passwordService->hash('VeryStrongPassword123!'),
            role: UserRole::Viewer,
            now: $now,
        );
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit');
        $viewerSession = $sessionService->createSession($viewer, '127.0.0.1', 'PHPUnit');

        /** @var CloudBackupService $cloudService */
        $cloudService = $container->get(CloudBackupService::class);
        $target = $cloudService->saveTarget($admin, null, [
            'name' => 'GD Hop Test',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '7',
            'client_id' => 'gd_cid_hop',
            'client_secret' => 'gd_sec_hop',
        ], '127.0.0.1');

        /** @var AdminBackupController $controller */
        $controller = $container->get(AdminBackupController::class);
        $reqFactory = new ServerRequestFactory();
        $resFactory = new ResponseFactory();

        // 1) Start als JSON (CSP-konformer fetch-Flow)
        $startJsonReq = $reqFactory->createServerRequest('POST', 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/start')
            ->withHeader('Accept', 'application/json')
            ->withParsedBody(['target_id' => (string) ($target->getId() ?? 0)])
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminSession->session);
        $startJsonRes = $controller->startCloudOAuth($startJsonReq, $resFactory->createResponse(), ['provider' => 'google_drive']);
        self::assertSame(200, $startJsonRes->getStatusCode());
        $startJsonBody = json_decode((string) $startJsonRes->getBody(), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($startJsonBody);
        self::assertTrue($startJsonBody['ok'] ?? false);
        self::assertIsString($startJsonBody['authorize_url'] ?? null);
        self::assertStringContainsString('accounts.google.com', $startJsonBody['authorize_url']);

        // 2) Start als HTML (No-JS-Fallback: kein 302 gegen CSP form-action 'self')
        $startHtmlReq = $reqFactory->createServerRequest('POST', 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/start')
            ->withHeader('Accept', 'text/html')
            ->withParsedBody(['target_id' => (string) ($target->getId() ?? 0)])
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminSession->session);
        $startHtmlRes = $controller->startCloudOAuth($startHtmlReq, $resFactory->createResponse(), ['provider' => 'google_drive']);
        self::assertSame(200, $startHtmlRes->getStatusCode());
        self::assertStringContainsString('accounts.google.com', (string) $startHtmlRes->getBody());

        // 3) Callback ohne Session (SameSite=Strict Cross-Site-Redirect) -> Same-Site-Hop mit hop=1
        $hopReq = $reqFactory->createServerRequest('GET', 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/callback?code=abc&state=xyz&ignored=1')
            ->withQueryParams(['code' => 'abc', 'state' => 'xyz', 'ignored' => '1'])
            ->withHeader('Accept', 'text/html');
        $hopRes = $controller->handleCloudOAuthCallback($hopReq, $resFactory->createResponse(), ['provider' => 'google_drive']);
        self::assertSame(200, $hopRes->getStatusCode());
        self::assertSame('no-store', $hopRes->getHeaderLine('Cache-Control'));
        $hopHtml = (string) $hopRes->getBody();
        self::assertStringContainsString('http-equiv="refresh"', $hopHtml);
        self::assertStringContainsString('hop=1', $hopHtml);
        self::assertStringContainsString('code=abc', $hopHtml);
        self::assertStringContainsString('state=xyz', $hopHtml);
        self::assertStringNotContainsString('ignored=1', $hopHtml);

        // 4) Callback ohne Session aber bereits hop=1 -> Redirect auf /login
        $unauthReq = $reqFactory->createServerRequest('GET', 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/callback?hop=1')
            ->withQueryParams(['hop' => '1'])
            ->withHeader('Accept', 'text/html');
        $unauthRes = $controller->handleCloudOAuthCallback($unauthReq, $resFactory->createResponse(), ['provider' => 'google_drive']);
        self::assertSame(302, $unauthRes->getStatusCode());
        self::assertSame('/login', $unauthRes->getHeaderLine('Location'));

        // 5) Callback als Nicht-Admin -> 403 Forbidden
        $viewerReq = $reqFactory->createServerRequest('GET', 'https://ops.example.test/admin/backup/cloud/oauth/google_drive/callback?hop=1&code=abc&state=xyz')
            ->withQueryParams(['hop' => '1', 'code' => 'abc', 'state' => 'xyz'])
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $viewer)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $viewerSession->session);
        $viewerRes = $controller->handleCloudOAuthCallback($viewerReq, $resFactory->createResponse(), ['provider' => 'google_drive']);
        self::assertSame(403, $viewerRes->getStatusCode());

        // 6) saveCloudTarget über HTTP-Controller persistiert folder_name (B-015 Regressionstest)
        $targetId = $target->getId() ?? 0;
        $saveReq = $reqFactory->createServerRequest('POST', 'https://ops.example.test/admin/backup/cloud/targets/' . $targetId)
            ->withHeader('Accept', 'application/json')
            ->withParsedBody([
                'name' => 'GD Hop Test',
                'is_enabled' => '1',
                'retention_count' => '7',
                'client_id' => 'gd_cid_hop',
                'client_secret' => '',
                'folder_name' => 'Heartbeat-Backups',
                'folder_id' => '',
            ])
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminSession->session);
        $saveRes = $controller->saveCloudTarget($saveReq, $resFactory->createResponse(), ['id' => (string) $targetId]);
        self::assertSame(200, $saveRes->getStatusCode());

        $listedAfterSave = $cloudService->listTargets($admin, '127.0.0.1');
        self::assertCount(1, $listedAfterSave);
        self::assertSame('Heartbeat-Backups', $listedAfterSave[0]['config']['folder_name']);
        self::assertSame('', $listedAfterSave[0]['config']['folder_id']);
    }

    private function createConfig(string $masterKeyHex): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => $masterKeyHex,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => false,
                'require_https' => true,
            ],
            'database' => [
                'driver' => 'pdo_sqlite',
                'memory' => true,
            ],
            'paths' => [
                'root' => $this->rootDir,
            ],
        ]);
    }

    /**
     * @param list<CloudBackupStorageAdapterInterface> $adapters
     */
    private function createService(array $adapters): CloudBackupService
    {
        return new CloudBackupService(
            entityManager: $this->em,
            settingsService: $this->settingsService,
            backupService: $this->backupService,
            cryptoService: $this->crypto,
            adapterRegistry: new CloudBackupAdapterRegistry($adapters),
            authorizationService: $this->auth,
            auditLogger: $this->auditLogger,
            logger: new NullLogger(),
        );
    }
}

final class InMemoryCloudAdapter implements CloudBackupStorageAdapterInterface
{
    /** @var list<string> */
    public array $deletedIds = [];

    /** @var list<CloudBackupFile> */
    private array $files;

    /**
     * @param list<CloudBackupFile> $initialFiles
     */
    public function __construct(
        private CloudBackupProvider $provider,
        array $initialFiles = [],
        private bool $shouldFailUpload = false,
    ) {
        $this->files = $initialFiles;
    }

    public function getProvider(): CloudBackupProvider
    {
        return $this->provider;
    }

    public function testConnection(array $config): string
    {
        return 'OK';
    }

    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile
    {
        if ($this->shouldFailUpload) {
            throw new CloudBackupException('Simulierter Upload-Fehler');
        }

        $file = new CloudBackupFile(
            remoteId: 'uploaded_' . count($this->files),
            filename: $filename,
            sizeBytes: strlen($binaryContent),
            modifiedAtUtc: new DateTimeImmutable('2026-12-13T03:05:00Z', new DateTimeZone('UTC')),
        );
        array_unshift($this->files, $file);

        return $file;
    }

    public function listBackups(array $config): array
    {
        usort($this->files, static fn (CloudBackupFile $a, CloudBackupFile $b): int => $b->modifiedAtUtc <=> $a->modifiedAtUtc);

        return $this->files;
    }

    public function deleteBackup(array $config, string $remoteId): void
    {
        $this->deletedIds[] = $remoteId;
        $this->files = array_values(array_filter(
            $this->files,
            static fn (CloudBackupFile $f): bool => $f->remoteId !== $remoteId,
        ));
    }
}
