<?php

declare(strict_types=1);

namespace App\Tests\Integration\Http;

use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Http\HostPolicy;
use App\Http\Middleware\CsrfMiddleware;
use App\Http\Middleware\SessionMiddleware;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Tests\Support\TestDatabaseFactory;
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
 * Deterministische Tests für `CookieHelper`, `SessionMiddleware` und `CsrfMiddleware` (T2.1).
 *
 * Verifiziert OWASP ASVS 5.0.0 V3.3.1–V3.3.4, V3.5.1, V3.5.3, V7.2–V7.4 und V14.3.1.
 */
final class SessionAndCsrfMiddlewareTest extends TestCase
{
    private BootstrapConfig $config;
    private EntityManagerInterface $em;
    private CookieHelper $cookieHelper;
    private SessionService $sessionService;
    private SessionMiddleware $sessionMiddleware;
    private CsrfMiddleware $csrfMiddleware;
    private User $user;

    protected function setUp(): void
    {
        $this->config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $this->em = TestDatabaseFactory::createMigratedEntityManager();

        $crypto = CryptoService::fromBootstrapConfig($this->config);
        $tokenGenerator = new TokenGenerator();
        $settings = new SettingsService($this->em, $crypto);
        $auditLogger = new AuditLogger($this->em->getConnection(), new Logger('mw-test', [new TestHandler()]));
        $hostPolicy = new HostPolicy($this->config);

        $this->cookieHelper = new CookieHelper($this->config);
        $this->sessionService = new SessionService($this->em, $tokenGenerator, $crypto, $settings, $auditLogger);
        $this->sessionMiddleware = new SessionMiddleware($hostPolicy, $this->cookieHelper, $this->sessionService, $tokenGenerator);
        $this->csrfMiddleware = new CsrfMiddleware($this->config, $hostPolicy, new ResponseFactory(), $auditLogger);

        $this->user = new User('admin', 'admin@example.test', '$argon2id$hash', UserRole::Admin);
        $this->em->persist($this->user);
        $this->em->flush();
    }

    public function testCookieHelperBuildsHardenedHostPrefixedCookiesAndClearSiteDataOnLogout(): void
    {
        $created = $this->sessionService->createSession($this->user, '198.51.100.1', 'Browser');
        $response = $this->cookieHelper->attachSessionCookie((new ResponseFactory())->createResponse(200), $created, 43200);

        $setCookies = $response->getHeader('Set-Cookie');
        self::assertNotEmpty($setCookies);

        $sessionHeader = $setCookies[0];
        // ASVS V3.3.1–V3.3.4: __Host-, Secure, HttpOnly, SameSite=Strict, Path=/, kein Domain-Attribut
        self::assertStringStartsWith('__Host-hb_session=' . $created->rawSessionToken, $sessionHeader);
        self::assertStringContainsString('Path=/', $sessionHeader);
        self::assertStringContainsString('Secure', $sessionHeader);
        self::assertStringContainsString('HttpOnly', $sessionHeader);
        self::assertStringContainsString('SameSite=Strict', $sessionHeader);
        self::assertStringNotContainsString('Domain=', $sessionHeader);

        // Logout setzt abgelaufene Cookies + Clear-Site-Data (ASVS V14.3.1)
        $logoutResponse = $this->cookieHelper->attachLogoutHeaders((new ResponseFactory())->createResponse(302));
        self::assertSame('"cache", "cookies", "storage"', $logoutResponse->getHeaderLine('Clear-Site-Data'));
        self::assertStringContainsString('__Host-hb_session=;', $logoutResponse->getHeader('Set-Cookie')[0]);
        self::assertStringContainsString('Max-Age=0', $logoutResponse->getHeader('Set-Cookie')[0]);
    }

    public function testSessionMiddlewareLoadsAuthenticatedSessionAndClearsStaleCookie(): void
    {
        $created = $this->sessionService->createSession($this->user, '198.51.100.1', 'Browser');

        $captured = new \stdClass();
        $captured->user = null;
        $captured->session = null;
        $captured->csrf = null;

        $innerHandler = new class ($captured) implements RequestHandlerInterface {
            public function __construct(private \stdClass $captured)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->captured->user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
                $this->captured->session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
                $this->captured->csrf = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

                return (new ResponseFactory())->createResponse(200);
            }
        };

        // 1. Gültiges Session-Cookie lädt Benutzer, Session und Synchronizer-CSRF-Token
        $validRequest = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken]);

        $validResponse = $this->sessionMiddleware->process($validRequest, $innerHandler);
        self::assertSame(200, $validResponse->getStatusCode());
        self::assertInstanceOf(User::class, $captured->user);
        self::assertInstanceOf(UserSession::class, $captured->session);
        self::assertSame($created->session->getCsrfToken(), $captured->csrf);

        // 2. Ungültiges/widerrufenes Cookie wird abgewiesen und per Max-Age=0 gelöscht
        $this->sessionService->revokeSession($created->session);

        $staleResponse = $this->sessionMiddleware->process($validRequest, $innerHandler);
        self::assertNull($captured->user);
        self::assertNull($captured->session);
        $setCookies = implode("\n", $staleResponse->getHeader('Set-Cookie'));
        self::assertStringContainsString('__Host-hb_session=; Path=/; Max-Age=0', $setCookies);
    }

    public function testSessionAndCsrfMiddlewaresBypassPingHostWithoutSettingCookies(): void
    {
        $request = (new ServerRequestFactory())->createServerRequest('POST', 'https://hb.example.test/api/v1/heartbeat');
        $response = $this->dispatchPipeline($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    public function testCsrfMiddlewareAcceptsValidFormAndHeaderTokensAndRejectsMissingOrWrongTokens(): void
    {
        $created = $this->sessionService->createSession($this->user, '198.51.100.1', 'Browser');
        $validCsrf = $created->session->getCsrfToken();

        // 1. GET auf UI erlaubt ohne CSRF-Token
        $getReq = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken]);
        self::assertSame(200, $this->dispatchPipeline($getReq)->getStatusCode());

        // 2. POST mit gültigem Formularfeld `_csrf` + `Sec-Fetch-Site: same-origin` + `Origin` -> 200
        $validFormPost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Sec-Fetch-Site', 'same-origin')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withParsedBody(['_csrf' => $validCsrf, 'name' => 'NAS']);
        self::assertSame(200, $this->dispatchPipeline($validFormPost)->getStatusCode());

        // 3. POST mit gültigem `X-CSRF-Token`-Header -> 200
        $validHeaderPost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices/1/pause')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Sec-Fetch-Site', 'same-origin')
            ->withHeader('X-CSRF-Token', $validCsrf);
        self::assertSame(200, $this->dispatchPipeline($validHeaderPost)->getStatusCode());

        // 4. POST ohne CSRF-Token -> 403
        $missingTokenPost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Sec-Fetch-Site', 'same-origin');
        self::assertSame(403, $this->dispatchPipeline($missingTokenPost)->getStatusCode());

        // 5. POST mit falschem CSRF-Token -> 403
        $wrongTokenPost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Sec-Fetch-Site', 'same-origin')
            ->withParsedBody(['_csrf' => str_repeat('f', 64)]);
        self::assertSame(403, $this->dispatchPipeline($wrongTokenPost)->getStatusCode());

        // 6. POST mit Cross-Site `Sec-Fetch-Site` trotz gültigem Token -> 403 (ASVS V3.5.3)
        $crossSitePost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Sec-Fetch-Site', 'cross-site')
            ->withParsedBody(['_csrf' => $validCsrf]);
        self::assertSame(403, $this->dispatchPipeline($crossSitePost)->getStatusCode());

        // 7. POST mit fremdem `Origin`-Header trotz gültigem Token -> 403
        $foreignOriginPost = (new ServerRequestFactory())
            ->createServerRequest('POST', 'https://ops.example.test/devices')
            ->withCookieParams(['__Host-hb_session' => $created->rawSessionToken])
            ->withHeader('Origin', 'https://evil.attacker.example')
            ->withHeader('Accept', 'application/json')
            ->withParsedBody(['_csrf' => $validCsrf]);
        $foreignOriginResponse = $this->dispatchPipeline($foreignOriginPost);
        self::assertSame(403, $foreignOriginResponse->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $foreignOriginResponse->getHeaderLine('Content-Type'));

        // Alle 4 CSRF-Ablehnungen wurden im Audit-Log protokolliert
        $csrfAuditRows = $this->em->getRepository(AuditLog::class)->findBy(['eventType' => 'security.csrf_rejected']);
        self::assertCount(4, $csrfAuditRows);
    }

    private function dispatchPipeline(ServerRequestInterface $request): ResponseInterface
    {
        $finalHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new ResponseFactory())->createResponse(200);
            }
        };

        $csrfHandler = new class ($this->csrfMiddleware, $finalHandler) implements RequestHandlerInterface {
            public function __construct(
                private CsrfMiddleware $csrfMiddleware,
                private RequestHandlerInterface $next,
            ) {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->csrfMiddleware->process($request, $this->next);
            }
        };

        return $this->sessionMiddleware->process($request, $csrfHandler);
    }
}
