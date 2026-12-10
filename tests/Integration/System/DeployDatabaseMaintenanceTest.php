<?php

declare(strict_types=1);

namespace App\Tests\Integration\System;

use App\Application\Service\Setup\SetupService;
use App\Application\Service\System\DeployDatabaseService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\AppSetting;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * End-to-End-Sicherheits- & Funktionstests für das SFTP-autorisierte HTTPS-DB-Maintenance-System (`E-006`).
 *
 * Prüft OWASP ASVS 5.0.0 V3.5.4, V4.1.2, V6.2.1, V8.2.1, V13.3.1 und V13.4.2.
 */
final class DeployDatabaseMaintenanceTest extends TestCase
{
    private string $taskFilePath;

    protected function setUp(): void
    {
        parent::setUp();
        $config = TestDatabaseFactory::createTestConfig();
        $this->taskFilePath = $config->rootPath . '/' . DeployDatabaseService::TASK_RELATIVE_PATH;
        if (is_file($this->taskFilePath)) {
            unlink($this->taskFilePath);
        }
    }

    protected function tearDown(): void
    {
        if (is_file($this->taskFilePath)) {
            unlink($this->taskFilePath);
        }
        parent::tearDown();
    }

    public function testEndpointIsInvisibleWithoutTaskFileAndEnforcesHostIsolationAndHttps(): void
    {
        $app = $this->createApp();
        $token = str_repeat('a', 64);

        // 1. Ohne var/.deploy-task.json -> immer 404 auf Ping-Host
        $resNoTask = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $token);
        self::assertSame(404, $resNoTask->getStatusCode());
        self::assertSame('', $resNoTask->getHeaderLine('Set-Cookie'));

        // 2. Auf UI-Host -> immer 404 (HostIsolationMiddleware, ASVS V3.5.4)
        $this->writeTaskFile('status', $token);
        $resUiHost = $this->postDeployDb($app, 'https://ops.example.test/cron/deploy-db', 'Bearer ' . $token);
        self::assertSame(404, $resUiHost->getStatusCode());
        self::assertFileExists($this->taskFilePath);

        // 3. Über Klartext-HTTP auf Ping-Host -> 426 Upgrade Required (ASVS V4.1.2)
        $resPlainHttp = $this->postDeployDb($app, 'http://hb.example.test/cron/deploy-db', 'Bearer ' . $token);
        self::assertSame(426, $resPlainHttp->getStatusCode());
        self::assertFileExists($this->taskFilePath);
    }

    public function testInvalidOrExpiredTokenFailsClosedAndConsumesTaskFileImmediately(): void
    {
        $app = $this->createApp();
        $validToken = bin2hex(random_bytes(32));
        $wrongToken = bin2hex(random_bytes(32));

        // Falscher Token -> 403 und Task-Datei sofort gelöscht (kein Online-Bruteforce / Replay)
        $this->writeTaskFile('status', $validToken);
        $resWrong = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $wrongToken);
        self::assertSame(403, $resWrong->getStatusCode());
        self::assertFileDoesNotExist($this->taskFilePath);

        // Nachträglicher Versuch mit dem eigentlich gültigen Token -> 404 (Task bereits verbraucht)
        $resAfterWrong = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $validToken);
        self::assertSame(404, $resAfterWrong->getStatusCode());

        // Abgelaufene Task-Datei -> 403 und Datei sofort gelöscht
        $this->writeTaskFile('status', $validToken, expiresOffsetSeconds: -10);
        $resExpired = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $validToken);
        self::assertSame(403, $resExpired->getStatusCode());
        self::assertFileDoesNotExist($this->taskFilePath);

        // Zu lange TTL (> 10 Min) -> 403 und Datei sofort gelöscht
        $this->writeTaskFile('status', $validToken, expiresOffsetSeconds: 3600);
        $resTooLongTtl = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $validToken);
        self::assertSame(403, $resTooLongTtl->getStatusCode());
        self::assertFileDoesNotExist($this->taskFilePath);
    }

    public function testStatusAndMigrateWorkflowAndIdempotency(): void
    {
        $app = $this->createApp();

        // 1. Status auf komplett leerer DB
        $token1 = bin2hex(random_bytes(32));
        $this->writeTaskFile('status', $token1);
        $statusRes = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $token1);
        self::assertSame(200, $statusRes->getStatusCode());
        self::assertFileDoesNotExist($this->taskFilePath);

        $statusBody = $this->decodeJson($statusRes);
        self::assertTrue($statusBody['ok'] ?? false);
        self::assertSame('status', $statusBody['action'] ?? null);
        self::assertSame(0, $statusBody['tables_count'] ?? null);
        self::assertFalse($statusBody['setup_completed'] ?? true);
        self::assertIsArray($statusBody['pending_migrations'] ?? null);
        self::assertGreaterThanOrEqual(2, count($statusBody['pending_migrations']));

        // Replay mit gleichem Token -> 404
        $replayRes = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $token1);
        self::assertSame(404, $replayRes->getStatusCode());

        // 2. Migrate auf leerer DB -> wendet alle Migrationen an
        $token2 = bin2hex(random_bytes(32));
        $this->writeTaskFile('migrate', $token2);
        $migrateRes = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $token2);
        self::assertSame(200, $migrateRes->getStatusCode());

        $migrateBody = $this->decodeJson($migrateRes);
        self::assertTrue($migrateBody['ok'] ?? false);
        self::assertGreaterThanOrEqual(2, $migrateBody['applied_count'] ?? 0);
        self::assertSame([], $migrateBody['pending_migrations'] ?? null);
        self::assertSame(17, $migrateBody['tables_count'] ?? null);

        // 3. Erneutes Migrate ist idempotent (0 neue Migrationen)
        $token3 = bin2hex(random_bytes(32));
        $this->writeTaskFile('migrate', $token3);
        $migrateAgainRes = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $token3);
        self::assertSame(200, $migrateAgainRes->getStatusCode());

        $migrateAgainBody = $this->decodeJson($migrateAgainRes);
        self::assertSame(0, $migrateAgainBody['applied_count'] ?? null);
    }

    public function testResetAllowsIncompleteSetupRecoveryBlocksCompletedSetupUnlessForced(): void
    {
        $app = $this->createApp();
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);

        // 1. Zuerst migrieren
        $tokenMigrate = bin2hex(random_bytes(32));
        $this->writeTaskFile('migrate', $tokenMigrate);
        $resMigrate = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $tokenMigrate);
        self::assertSame(200, $resMigrate->getStatusCode());

        // 2. Unvollständiges Setup simulieren (1 Admin-User existiert, aber setup.completed_at fehlt)
        $now = new DateTimeImmutable('2026-12-10 22:00:00', new DateTimeZone('UTC'));
        $em->persist(new User('admin', 'admin@example.test', '$argon2id$dummy', UserRole::Admin, $now));
        $em->flush();

        // Standard-Reset (force_reset = false) MUSS bei unvollständigem Setup erlaubt sein!
        $tokenResetIncomplete = bin2hex(random_bytes(32));
        $this->writeTaskFile('reset', $tokenResetIncomplete, forceReset: false);
        $resResetIncomplete = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $tokenResetIncomplete);
        self::assertSame(200, $resResetIncomplete->getStatusCode());

        $resetBody = $this->decodeJson($resResetIncomplete);
        self::assertTrue($resetBody['ok'] ?? false);
        self::assertGreaterThanOrEqual(17, $resetBody['dropped_count'] ?? 0);

        // 3. Erneut migrieren und Setup als regulär abgeschlossen markieren
        $tokenMigrate2 = bin2hex(random_bytes(32));
        $this->writeTaskFile('migrate', $tokenMigrate2);
        self::assertSame(
            200,
            $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $tokenMigrate2)->getStatusCode(),
        );

        $em->persist(new User('admin', 'admin@example.test', '$argon2id$dummy', UserRole::Admin, $now));
        $em->persist(new AppSetting(SetupService::KEY_SETUP_COMPLETED_AT, '2026-12-10T22:00:00Z', false, $now));
        $em->flush();

        // 4. Standard-Reset (force_reset = false) MUSS bei abgeschlossenem Setup mit 409 abgewiesen werden!
        $tokenResetBlocked = bin2hex(random_bytes(32));
        $this->writeTaskFile('reset', $tokenResetBlocked, forceReset: false);
        $resBlocked = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $tokenResetBlocked);
        self::assertSame(409, $resBlocked->getStatusCode());
        self::assertSame(1, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM users'));

        // 5. Expliziter Force-Reset (force_reset = true) löscht alle Tabellen sauber
        $tokenForceReset = bin2hex(random_bytes(32));
        $this->writeTaskFile('reset', $tokenForceReset, forceReset: true);
        $resForced = $this->postDeployDb($app, 'https://hb.example.test/cron/deploy-db', 'Bearer ' . $tokenForceReset);
        self::assertSame(200, $resForced->getStatusCode());

        $forcedBody = $this->decodeJson($resForced);
        self::assertTrue($forcedBody['force_reset'] ?? false);
        self::assertGreaterThanOrEqual(17, $forcedBody['dropped_count'] ?? 0);
    }

    /**
     * @return App<ContainerInterface>
     */
    private function createApp(): App
    {
        $config = TestDatabaseFactory::createTestConfig();

        return ApplicationFactory::create($config);
    }

    private function writeTaskFile(
        string $action,
        string $rawToken,
        bool $forceReset = false,
        int $expiresOffsetSeconds = 300,
    ): void {
        $dir = dirname($this->taskFilePath);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        $expiresAt = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->modify(($expiresOffsetSeconds >= 0 ? '+' : '') . $expiresOffsetSeconds . ' seconds')
            ->format('Y-m-d\TH:i:s\Z');

        $payload = json_encode([
            'action' => $action,
            'force_reset' => $forceReset,
            'token_hash' => hash('sha256', $rawToken),
            'expires_at_utc' => $expiresAt,
        ], JSON_THROW_ON_ERROR);

        file_put_contents($this->taskFilePath, $payload);
    }

    /**
     * @param App<ContainerInterface> $app
     */
    private function postDeployDb(
        App $app,
        string $url,
        string $authorizationHeader,
    ): ResponseInterface {
        $request = (new ServerRequestFactory())
            ->createServerRequest('POST', $url, ['REMOTE_ADDR' => '198.51.100.42'])
            ->withHeader('Authorization', $authorizationHeader)
            ->withHeader('Accept', 'application/json');

        return $app->handle($request);
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeJson(ResponseInterface $response): array
    {
        $body = (string) $response->getBody();
        /** @var mixed $decoded */
        $decoded = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
