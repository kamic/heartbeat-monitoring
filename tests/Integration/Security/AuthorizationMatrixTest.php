<?php

declare(strict_types=1);

namespace App\Tests\Integration\Security;

use App\Application\Security\AuthorizationException;
use App\Application\Security\AuthorizationService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\UserRole;
use App\Http\Middleware\RequireAdminMiddleware;
use App\Http\Middleware\RequireAuthMiddleware;
use App\Http\Middleware\RequireRecentAuthMiddleware;
use App\Http\Middleware\SessionMiddleware;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Deterministische Matrix-Tests für `AuthorizationService` & Route-Middlewares (T2.2).
 *
 * Verifiziert OWASP ASVS 5.0.0 V7.5.1, V8.2.1–V8.3.1, V15.3.1, V15.3.3 und V16.3.2.
 */
final class AuthorizationMatrixTest extends TestCase
{
    private EntityManagerInterface $em;
    private AuditLogger $auditLogger;
    private AuthorizationService $authz;
    private SessionService $sessionService;

    private User $admin;
    private User $viewer;
    private Location $allowedLocation;
    private Location $foreignLocation;
    private Device $allowedDevice;
    private Device $foreignDevice;

    protected function setUp(): void
    {
        $this->em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x11", 32));
        $settings = new SettingsService($this->em, $crypto);
        $this->auditLogger = new AuditLogger($this->em->getConnection(), new Logger('authz-test', [new TestHandler()]));

        $this->authz = new AuthorizationService($this->auditLogger);
        $this->sessionService = new SessionService(
            $this->em,
            new TokenGenerator(),
            $crypto,
            $settings,
            $this->auditLogger,
        );

        $this->allowedLocation = new Location('Zuhause', str_repeat('a', 32));
        $this->foreignLocation = new Location('Büro', str_repeat('b', 32));
        $this->em->persist($this->allowedLocation);
        $this->em->persist($this->foreignLocation);

        $this->admin = new User('admin', 'admin@example.test', '$argon2id$hash', UserRole::Admin);
        $this->admin->setMustSetupMfa(false);
        $this->em->persist($this->admin);

        $this->viewer = new User('viewer', 'viewer@example.test', '$argon2id$hash', UserRole::Viewer);
        $this->viewer->setMustSetupMfa(false);
        $this->viewer->assignLocation($this->allowedLocation);
        $this->em->persist($this->viewer);

        $this->allowedDevice = new Device(
            $this->allowedLocation,
            'NAS Zuhause',
            'nas-zuhause',
            '11111111-1111-4111-8111-111111111111',
            str_repeat('c', 32),
        );
        $this->allowedDevice->setFilterRulesJson('{"only_post":true}');
        $this->em->persist($this->allowedDevice);

        $this->foreignDevice = new Device(
            $this->foreignLocation,
            'Server Büro',
            'server-buero',
            '22222222-2222-4222-8222-222222222222',
            str_repeat('d', 32),
        );
        $this->em->persist($this->foreignDevice);

        $this->em->flush();
    }

    public function testAdminAndViewerLocationAndDeviceIdorMatrix(): void
    {
        // Admin sieht & verwaltet alle Standorte und Geräte
        self::assertTrue($this->authz->isAdmin($this->admin));
        self::assertTrue($this->authz->canViewLocation($this->admin, $this->allowedLocation));
        self::assertTrue($this->authz->canViewLocation($this->admin, $this->foreignLocation));
        self::assertTrue($this->authz->canViewDevice($this->admin, $this->allowedDevice));
        self::assertTrue($this->authz->canViewDevice($this->admin, $this->foreignDevice));
        self::assertTrue($this->authz->canManageLocations($this->admin));
        self::assertTrue($this->authz->canManageDevices($this->admin));
        self::assertNull($this->authz->getAccessibleLocationIdsForQuery($this->admin));

        // Viewer sieht ausschließlich zugewiesenen Standort + zugehöriges Gerät (IDOR-Schutz, ASVS V8.2.2)
        self::assertFalse($this->authz->isAdmin($this->viewer));
        self::assertTrue($this->authz->canViewLocation($this->viewer, $this->allowedLocation));
        self::assertFalse($this->authz->canViewLocation($this->viewer, $this->foreignLocation));
        self::assertTrue($this->authz->canViewDevice($this->viewer, $this->allowedDevice));
        self::assertFalse($this->authz->canViewDevice($this->viewer, $this->foreignDevice));
        self::assertFalse($this->authz->canManageLocations($this->viewer));
        self::assertFalse($this->authz->canManageDevices($this->viewer));
        self::assertSame([$this->allowedLocation->getId()], $this->authz->getAccessibleLocationIdsForQuery($this->viewer));

        // Zugriff des Viewers auf fremden Standort wirft AuthorizationException + schreibt Audit-Log
        try {
            $this->authz->assertCanViewLocation($this->viewer, $this->foreignLocation, '198.51.100.5');
            self::fail('Viewer-Zugriff auf fremden Standort hätte blockiert werden müssen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // Zugriff des Viewers auf fremdes Gerät wirft AuthorizationException
        try {
            $this->authz->assertCanViewDevice($this->viewer, $this->foreignDevice, '198.51.100.5');
            self::fail('Viewer-Zugriff auf fremdes Gerät hätte blockiert werden müssen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        $auditRows = $this->em->getRepository(AuditLog::class)->findBy(['eventType' => 'security.authz_denied']);
        self::assertCount(2, $auditRows);
    }

    public function testBoplaFieldFilteringHidesSensitiveFieldsFromViewerAndMassAssignmentFilter(): void
    {
        // Standort-Projektion: Viewer bekommt KEINEN ping_key (ASVS V8.2.3 / V15.3.1)
        $viewerLoc = $this->authz->projectLocationForUser($this->viewer, $this->allowedLocation);
        self::assertSame('Zuhause', $viewerLoc['name']);
        self::assertArrayNotHasKey('ping_key', $viewerLoc);

        $adminLoc = $this->authz->projectLocationForUser($this->admin, $this->allowedLocation);
        self::assertSame(str_repeat('a', 32), $adminLoc['ping_key']);

        // Geräte-Projektion: Viewer bekommt KEINE ping_uuid, ping_token oder filter_rules_json
        $viewerDev = $this->authz->projectDeviceForUser($this->viewer, $this->allowedDevice);
        self::assertSame('NAS Zuhause', $viewerDev['name']);
        self::assertArrayNotHasKey('ping_uuid', $viewerDev);
        self::assertArrayNotHasKey('ping_token', $viewerDev);
        self::assertArrayNotHasKey('filter_rules_json', $viewerDev);
        self::assertArrayNotHasKey('last_alert_at', $viewerDev);

        $adminDev = $this->authz->projectDeviceForUser($this->admin, $this->allowedDevice);
        self::assertSame('11111111-1111-4111-8111-111111111111', $adminDev['ping_uuid']);
        self::assertSame(str_repeat('c', 32), $adminDev['ping_token']);
        self::assertSame('{"only_post":true}', $adminDev['filter_rules_json']);

        // Mass-Assignment-Schutz (ASVS V15.3.3): nicht erlaubte Felder werden verworfen
        $sanitizedInput = $this->authz->filterAllowedInputFields(
            ['name' => 'Neuer Name', 'role' => 'admin', 'is_active' => true, 'ping_key' => 'evil'],
            ['name'],
        );
        self::assertSame(['name' => 'Neuer Name'], $sanitizedInput);
    }

    public function testOwnershipChecksForChannelsSessionsPasskeysAndNotificationScopes(): void
    {
        $adminChannel = new NotificationChannel($this->admin, NotificationChannelType::Pushover, 'Admin Push', 'v1:enc');
        $viewerChannel = new NotificationChannel($this->viewer, NotificationChannelType::Email, 'Viewer Mail', 'v1:enc');
        $adminPasskey = new UserPasskey($this->admin, 'cred-admin', '{}', 'Admin Key');
        $viewerPasskey = new UserPasskey($this->viewer, 'cred-viewer', '{}', 'Viewer Key');

        $this->em->persist($adminChannel);
        $this->em->persist($viewerChannel);
        $this->em->persist($adminPasskey);
        $this->em->persist($viewerPasskey);
        $this->em->flush();

        $adminSession = $this->sessionService->createSession($this->admin, '198.51.100.1', 'UA')->session;
        $viewerSession = $this->sessionService->createSession($this->viewer, '198.51.100.2', 'UA')->session;

        // Alarmkanäle: strikt nur eigene
        self::assertTrue($this->authz->canManageNotificationChannel($this->viewer, $viewerChannel));
        self::assertFalse($this->authz->canManageNotificationChannel($this->viewer, $adminChannel));
        self::assertFalse($this->authz->canManageNotificationChannel($this->admin, $viewerChannel));

        // Alarm-Scope für Viewer nur auf zugewiesene Standorte begrenzt
        self::assertTrue($this->authz->canUseNotificationLocationScope($this->viewer, [(int) $this->allowedLocation->getId()]));
        self::assertFalse($this->authz->canUseNotificationLocationScope($this->viewer, [(int) $this->foreignLocation->getId()]));
        self::assertTrue($this->authz->canUseNotificationLocationScope($this->admin, [(int) $this->foreignLocation->getId()]));

        // Sessions: Viewer nur eigene, Admin eigene + fremde (ASVS V7.4.5)
        self::assertTrue($this->authz->canRevokeSession($this->viewer, $viewerSession));
        self::assertFalse($this->authz->canRevokeSession($this->viewer, $adminSession));
        self::assertTrue($this->authz->canRevokeSession($this->admin, $viewerSession));

        // Passkeys: strikt nur eigene
        self::assertTrue($this->authz->canManagePasskey($this->viewer, $viewerPasskey));
        self::assertFalse($this->authz->canManagePasskey($this->viewer, $adminPasskey));
    }

    public function testRouteMiddlewaresEnforceAuthMfaAdminAndRecentAuth(): void
    {
        $now = new DateTimeImmutable('2026-12-07 18:00:00', new DateTimeZone('UTC'));
        $adminCreated = $this->sessionService->createSession($this->admin, '198.51.100.1', 'Browser', true, $now);
        $viewerCreated = $this->sessionService->createSession($this->viewer, '198.51.100.2', 'Browser', true, $now);

        $okHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new ResponseFactory())->createResponse(200);
            }
        };

        $requireAuth = new RequireAuthMiddleware(new ResponseFactory());
        $requireAdmin = new RequireAdminMiddleware($this->authz, new ResponseFactory(), $this->auditLogger);
        $factory = new ServerRequestFactory();

        // 1. RequireAuth: unauthentifiziert GET -> 302 /login, JSON -> 401
        $unauthGet = $requireAuth->process($factory->createServerRequest('GET', 'https://ops.example.test/'), $okHandler);
        self::assertSame(302, $unauthGet->getStatusCode());
        self::assertSame('/login', $unauthGet->getHeaderLine('Location'));

        $unauthJson = $requireAuth->process(
            $factory->createServerRequest('GET', 'https://ops.example.test/')->withHeader('Accept', 'application/json'),
            $okHandler,
        );
        self::assertSame(401, $unauthJson->getStatusCode());

        // 2. RequireAuth: zwingendes Erst-MFA-Onboarding leitet auf /mfa/setup um, erlaubt /mfa/setup & /logout
        $this->viewer->setMustSetupMfa(true);
        $mfaReqDashboard = $factory->createServerRequest('GET', 'https://ops.example.test/')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->viewer)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $viewerCreated->session);
        $mfaRedirect = $requireAuth->process($mfaReqDashboard, $okHandler);
        self::assertSame(302, $mfaRedirect->getStatusCode());
        self::assertSame('/mfa/setup', $mfaRedirect->getHeaderLine('Location'));

        $mfaSetupReq = $factory->createServerRequest('GET', 'https://ops.example.test/mfa/setup')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->viewer)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $viewerCreated->session);
        self::assertSame(200, $requireAuth->process($mfaSetupReq, $okHandler)->getStatusCode());
        $this->viewer->setMustSetupMfa(false);

        // 3. RequireAdmin: Admin -> 200, Viewer -> 403
        $adminReq = $factory->createServerRequest('GET', 'https://ops.example.test/admin/users')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminCreated->session);
        self::assertSame(200, $requireAdmin->process($adminReq, $okHandler)->getStatusCode());

        $viewerAdminReq = $factory->createServerRequest('GET', 'https://ops.example.test/admin/users')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->viewer)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $viewerCreated->session);
        self::assertSame(403, $requireAdmin->process($viewerAdminReq, $okHandler)->getStatusCode());

        // 4. RequireRecentAuth (< 10 Min, ASVS V7.5.1):
        // Bei +5 Min erlaubt (200)
        $recentOkMw = new RequireRecentAuthMiddleware(
            $this->sessionService,
            new ResponseFactory(),
            $this->auditLogger,
            600,
            $now->modify('+5 minutes'),
        );
        self::assertSame(200, $recentOkMw->process($adminReq, $okHandler)->getStatusCode());

        // Bei +11 Min: Browser-GET -> 302 /reauth?return=..., POST -> 403 + X-Reauth-Required: 1
        $recentExpiredMw = new RequireRecentAuthMiddleware(
            $this->sessionService,
            new ResponseFactory(),
            $this->auditLogger,
            600,
            $now->modify('+11 minutes'),
        );

        $expiredGetReq = $factory->createServerRequest('GET', 'https://ops.example.test/account/password')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminCreated->session);
        $expiredGetRes = $recentExpiredMw->process($expiredGetReq, $okHandler);
        self::assertSame(302, $expiredGetRes->getStatusCode());
        self::assertSame('/reauth?return=%2Faccount%2Fpassword', $expiredGetRes->getHeaderLine('Location'));
        self::assertSame('1', $expiredGetRes->getHeaderLine('X-Reauth-Required'));

        $expiredPostReq = $factory->createServerRequest('POST', 'https://ops.example.test/account/password')
            ->withAttribute(SessionMiddleware::ATTRIBUTE_USER, $this->admin)
            ->withAttribute(SessionMiddleware::ATTRIBUTE_SESSION, $adminCreated->session);
        $expiredPostRes = $recentExpiredMw->process($expiredPostReq, $okHandler);
        self::assertSame(403, $expiredPostRes->getStatusCode());
        self::assertSame('1', $expiredPostRes->getHeaderLine('X-Reauth-Required'));
    }

    public function testErrorHandlerMapsServiceLayerAuthorizationExceptionTo403(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $authz = $this->authz;
        $viewer = $this->viewer;
        $foreignLocation = $this->foreignLocation;

        $app->get('/locations/foreign', function (ServerRequestInterface $request, ResponseInterface $response) use ($authz, $viewer, $foreignLocation): ResponseInterface {
            $authz->assertCanViewLocation($viewer, $foreignLocation);

            return $response;
        });

        $response = $app->handle((new ServerRequestFactory())->createServerRequest('GET', 'https://ops.example.test/locations/foreign'));
        self::assertSame(403, $response->getStatusCode());
        self::assertStringContainsString('Zugriff verweigert.', (string) $response->getBody());
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
    }
}
