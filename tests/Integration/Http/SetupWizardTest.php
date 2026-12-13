<?php

declare(strict_types=1);

namespace App\Tests\Integration\Http;

use App\Application\Service\SettingsService;
use App\Application\Service\Setup\SetupAlreadyCompletedException;
use App\Application\Service\Setup\SetupService;
use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Infrastructure\Crypto\PasswordService;
use App\Tests\Support\TestDatabaseFactory;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * End-to-End-HTTP-Integrationstests für den Erst-Setup-Assistenten (`/setup`, T2.3).
 *
 * Verifiziert OWASP ASVS 5.0.0 V6.3.2 und V13.2.3 sowie die vollständige Middleware-Kette.
 */
final class SetupWizardTest extends TestCase
{
    public function testSetupFlowOnEmptyDatabaseSucceedsAndPermanentlyLocksAfterwards(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $factory = new ServerRequestFactory();

        // 1. Auf Ping-Subdomain ist /setup strikt gesperrt (404, Host-Isolation)
        $pingRes = $app->handle($factory->createServerRequest('GET', 'https://hb.example.test/setup'));
        self::assertSame(404, $pingRes->getStatusCode());

        // 2. GET /setup auf komplett leerer (unmigrierter) SQLite-DB -> 200 OK + Pre-Login-CSRF-Cookie
        $getRes = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/setup'));
        self::assertSame(200, $getRes->getStatusCode());
        self::assertSame('text/html; charset=UTF-8', $getRes->getHeaderLine('Content-Type'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $getRes->getHeaderLine('Cache-Control'));

        $html = (string) $getRes->getBody();
        self::assertStringContainsString('Erst-Setup – Heartbeat Monitoring', $html);
        self::assertStringContainsString('PHP-Version (&gt;= 8.5)', $html);
        self::assertStringNotContainsString('FEHLER', $html);

        $csrfCookie = $this->extractCookieValue($getRes->getHeader('Set-Cookie'), '__Host-hb_csrf');
        self::assertNotNull($csrfCookie);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $csrfCookie);

        // 3. POST /setup ohne CSRF-Token -> 403 Forbidden
        $noCsrfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/setup')
                ->withParsedBody(['username' => 'opslead']),
        );
        self::assertSame(403, $noCsrfRes->getStatusCode());

        // 4. POST /setup mit schwachem/kontextbezogenem Passwort -> 422 Unprocessable Entity
        $weakPwRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/setup')
                ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'app_name' => 'Heimnetz Status',
                    'username' => 'opslead',
                    'email' => 'opslead@example.test',
                    'password' => 'zu-kurz',
                    'password_confirm' => 'zu-kurz',
                ]),
        );
        self::assertSame(422, $weakPwRes->getStatusCode());
        self::assertStringNotContainsString('zu-kurz', (string) $weakPwRes->getBody());

        // 5. POST /setup mit gültigen Eingaben & starker Passphrase -> 201 Created
        $strongPassphrase = 'sonnenaufgang-bergtour-kaffee-2026!';
        $postRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/setup')
                ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'app_name' => 'Heimnetz Status',
                    'username' => 'OpsLead',
                    'email' => 'OpsLead@Example.Test',
                    'password' => $strongPassphrase,
                    'password_confirm' => $strongPassphrase,
                    // Mass-Assignment-Versuch: role=viewer darf ignoriert werden!
                    'role' => 'viewer',
                ]),
        );

        self::assertSame(201, $postRes->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $postRes->getHeaderLine('Content-Type'));

        /** @var mixed $payload */
        $payload = json_decode((string) $postRes->getBody(), true);
        self::assertIsArray($payload);
        self::assertSame('completed', $payload['status']);
        self::assertSame('opslead', $payload['admin_username']);
        self::assertTrue($payload['must_setup_mfa']);
        self::assertSame('https://hb.example.test/cron/run', $payload['cron_endpoint']);
        self::assertIsString($payload['cron_token']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $payload['cron_token']);

        // Session-Cookie wurde direkt gehärtet gesetzt
        $sessionCookie = $this->extractCookieValue($postRes->getHeader('Set-Cookie'), '__Host-hb_session');
        self::assertNotNull($sessionCookie);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $sessionCookie);

        // Datenbankzustand deterministisch verifizieren
        $container = $app->getContainer();
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);

        /** @var list<User> $users */
        $users = $em->getRepository(User::class)->findAll();
        self::assertCount(1, $users);
        self::assertSame('opslead', $users[0]->getUsername());
        self::assertSame('opslead@example.test', $users[0]->getEmail());
        self::assertSame(UserRole::Admin, $users[0]->getRole());
        self::assertTrue($users[0]->isActive());
        self::assertTrue($users[0]->mustSetupMfa());
        self::assertTrue($passwordService->verify($strongPassphrase, $users[0]->getPasswordHash()));

        // Standard-Einstellungen & Cron-Token-Hash (niemals Klartext!) in DB
        self::assertSame('Heimnetz Status', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertSame(90, $settings->getInt(SettingsService::KEY_RETENTION_PINGS_DAYS));
        self::assertSame(hash('sha256', $payload['cron_token']), $settings->get(SettingsService::KEY_CRON_TOKEN_HASH));
        self::assertNotSame($payload['cron_token'], $settings->get(SettingsService::KEY_CRON_TOKEN_HASH));

        // Audit-Log enthält setup.completed ohne Passwort oder Cron-Token
        /** @var list<AuditLog> $auditRows */
        $auditRows = $em->getRepository(AuditLog::class)->findBy(['eventType' => 'setup.completed']);
        self::assertCount(1, $auditRows);
        self::assertStringNotContainsString($strongPassphrase, (string) $auditRows[0]->getDetailsJson());
        self::assertStringNotContainsString($payload['cron_token'], (string) $auditRows[0]->getDetailsJson());

        // 6. Dauerhafte Sperre nach Setup: erneutes GET & POST /setup liefern 404 Not Found!
        $secondGet = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/setup'));
        self::assertSame(404, $secondGet->getStatusCode());

        $secondPost = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/setup')
                ->withCookieParams(['__Host-hb_session' => $sessionCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('X-CSRF-Token', $this->extractSessionCsrf($em))
                ->withParsedBody(['username' => 'hacker']),
        );
        self::assertSame(404, $secondPost->getStatusCode());

        /** @var SetupService $setupService */
        $setupService = $container->get(SetupService::class);
        $this->expectException(SetupAlreadyCompletedException::class);
        $setupService->completeSetup('hacker', 'h@example.test', $strongPassphrase, $strongPassphrase, 'X', '127.0.0.1', 'UA');
    }

    public function testEnvironmentCheckRejectsAllZeroPlaceholderMasterKey(): void
    {
        $config = BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => str_repeat('0', 64),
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
                'root' => dirname(__DIR__, 3),
            ],
        ]);

        $app = ApplicationFactory::create($config);
        /** @var SetupService $setupService */
        $setupService = $app->getContainer()->get(SetupService::class);

        $report = $setupService->checkEnvironment();
        self::assertFalse($report->allRequiredPassed());
        self::assertNotEmpty($report->getFailedRequiredLabels());
    }

    /**
     * @param array<string> $setCookieHeaders
     */
    private function extractCookieValue(array $setCookieHeaders, string $cookieName): ?string
    {
        foreach ($setCookieHeaders as $header) {
            if (preg_match('/^' . preg_quote($cookieName, '/') . '=([^;]+)/', $header, $matches) === 1) {
                return rawurldecode($matches[1]);
            }
        }

        return null;
    }

    private function extractSessionCsrf(EntityManagerInterface $em): string
    {
        $csrf = $em->getConnection()->fetchOne('SELECT csrf_token FROM user_sessions LIMIT 1');

        return is_string($csrf) ? $csrf : '';
    }
}
