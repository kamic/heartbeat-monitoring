<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Http\CookieHelper;
use App\Http\HostPolicy;
use App\Http\Middleware\SecurityHeadersMiddleware;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Cookies;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Deterministische Tests für `SecurityHeadersMiddleware` und die Slim-Middleware-Kette (T1.2).
 *
 * Verifiziert OWASP ASVS 5.0.0 V3.4.1–V3.4.6, V4.1.1, V14.3.2.
 */
final class SecurityHeadersMiddlewareTest extends TestCase
{
    private const string VALID_MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    public function testUiResponseContainsAllRequiredAsvsSecurityHeaders(): void
    {
        $config = $this->createConfig(requireHttps: true);
        $middleware = new SecurityHeadersMiddleware($config, new HostPolicy($config));

        $handler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $response = (new ResponseFactory())
                    ->createResponse(200)
                    ->withHeader('X-Powered-By', 'PHP/8.5.4')
                    ->withHeader('Content-Type', 'text/html');
                $response->getBody()->write('<h1>Dashboard</h1>');

                return $response;
            }
        };

        $request = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/')
            ->withHeader('Origin', 'https://attacker.example');
        $response = $middleware->process($request, $handler);

        // V3.4.1: HSTS >= 1 Jahr + includeSubDomains
        self::assertSame(
            'max-age=31536000; includeSubDomains',
            $response->getHeaderLine('Strict-Transport-Security'),
        );

        // V3.4.2: Keine reflektierten oder offenen CORS-Header
        self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'));

        // V3.4.3 & V3.4.6: Strikte CSP ohne unsafe-inline/unsafe-eval
        $csp = $response->getHeaderLine('Content-Security-Policy');
        self::assertStringContainsString("default-src 'self'", $csp);
        self::assertStringContainsString("script-src 'self'", $csp);
        self::assertStringContainsString("style-src 'self'", $csp);
        self::assertStringContainsString("object-src 'none'", $csp);
        self::assertStringContainsString("base-uri 'none'", $csp);
        self::assertStringContainsString("frame-ancestors 'none'", $csp);
        self::assertStringContainsString('upgrade-insecure-requests', $csp);
        self::assertStringNotContainsString('unsafe-inline', $csp);
        self::assertStringNotContainsString('unsafe-eval', $csp);

        // V3.4.4, V3.4.5, V3.4.6, V14.3.2
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('same-origin', $response->getHeaderLine('Referrer-Policy'));
        self::assertSame('DENY', $response->getHeaderLine('X-Frame-Options'));
        self::assertSame('same-origin', $response->getHeaderLine('Cross-Origin-Opener-Policy'));
        self::assertSame('require-corp', $response->getHeaderLine('Cross-Origin-Embedder-Policy'));
        self::assertSame('same-origin', $response->getHeaderLine('Cross-Origin-Resource-Policy'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $response->getHeaderLine('Cache-Control'));
        self::assertNotSame('', $response->getHeaderLine('Permissions-Policy'));

        // X-Powered-By entfernt
        self::assertFalse($response->hasHeader('X-Powered-By'));

        // V4.1.1: charset=UTF-8 automatisch an text/html angehängt
        self::assertSame('text/html; charset=UTF-8', $response->getHeaderLine('Content-Type'));
    }

    public function testPingHostGetsMinimalDefaultSrcNoneCsp(): void
    {
        $config = $this->createConfig(requireHttps: true);
        $middleware = new SecurityHeadersMiddleware($config, new HostPolicy($config));

        $handler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $response = (new ResponseFactory())
                    ->createResponse(200)
                    ->withHeader('Content-Type', 'application/json');
                $response->getBody()->write('{"ok":true}');

                return $response;
            }
        };

        $request = (new ServerRequestFactory())->createServerRequest('POST', 'https://hb.example.test/api/v1/heartbeat');
        $response = $middleware->process($request, $handler);

        self::assertSame(
            "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            $response->getHeaderLine('Content-Security-Policy'),
        );
        self::assertSame('max-age=31536000; includeSubDomains', $response->getHeaderLine('Strict-Transport-Security'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('no-referrer', $response->getHeaderLine('Referrer-Policy'));
        self::assertSame('require-corp', $response->getHeaderLine('Cross-Origin-Embedder-Policy'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
    }

    public function testContentTypeFallbackAndNoBodyStatusHandling(): void
    {
        $config = $this->createConfig(requireHttps: false);
        $middleware = new SecurityHeadersMiddleware($config, new HostPolicy($config));

        // Antwort mit Body aber ohne Content-Type erhält text/plain; charset=UTF-8
        $missingContentTypeHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $response = (new ResponseFactory())->createResponse(200);
                $response->getBody()->write('plain');

                return $response;
            }
        };
        $plainHttpRequest = (new ServerRequestFactory())->createServerRequest('GET', 'http://ops.example.test/');
        $res1 = $middleware->process($plainHttpRequest, $missingContentTypeHandler);

        self::assertSame('text/plain; charset=UTF-8', $res1->getHeaderLine('Content-Type'));
        // Im lokalen HTTP-Dev-Modus ohne requireHttps kein HSTS und kein upgrade-insecure-requests
        self::assertFalse($res1->hasHeader('Strict-Transport-Security'));
        self::assertStringNotContainsString('upgrade-insecure-requests', $res1->getHeaderLine('Content-Security-Policy'));

        // 204 No Content ohne Body bleibt ohne erzwungenen Content-Type
        $noContentHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new ResponseFactory())->createResponse(204);
            }
        };
        $res2 = $middleware->process($plainHttpRequest, $noContentHandler);
        self::assertFalse($res2->hasHeader('Content-Type'));
    }

    public function testApplicationPipelineAppliesSecurityHeadersToAllErrorAndIsolationResponses(): void
    {
        $config = $this->createConfig(requireHttps: true);
        $app = ApplicationFactory::create($config);

        $app->get('/dashboard', function (ServerRequestInterface $request, ResponseInterface $response): ResponseInterface {
            $response->getBody()->write('<h1>OK</h1>');

            return $response->withHeader('Content-Type', 'text/html');
        });
        $app->get('/cron/security-headers-probe', function (ServerRequestInterface $request, ResponseInterface $response): ResponseInterface {
            $response->getBody()->write('OK');

            return $response->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        });

        $factory = new ServerRequestFactory();

        // 1. Reguläre UI-Antwort
        $uiOk = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/dashboard'));
        self::assertSame(200, $uiOk->getStatusCode());
        self::assertSame('text/html; charset=UTF-8', $uiOk->getHeaderLine('Content-Type'));
        $this->assertBaselineSecurityHeaders($uiOk, 'same-origin');

        // 2. Reguläre Ping-/Cron-Antwort
        $pingOk = $app->handle($factory->createServerRequest('GET', 'https://hb.example.test/cron/security-headers-probe'));
        self::assertSame(200, $pingOk->getStatusCode());
        $this->assertBaselineSecurityHeaders($pingOk, 'no-referrer');

        // 3. Ping-/Cron-Route auf UI-Host -> 404 inkl. Security-Header
        $pingOnUi = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/cron/security-headers-probe'));
        self::assertSame(404, $pingOnUi->getStatusCode());
        $this->assertBaselineSecurityHeaders($pingOnUi, 'same-origin');

        // 4. UI-Route auf Ping-Host -> 404 inkl. Security-Header
        $uiOnPing = $app->handle($factory->createServerRequest('GET', 'https://hb.example.test/dashboard'));
        self::assertSame(404, $uiOnPing->getStatusCode());
        $this->assertBaselineSecurityHeaders($uiOnPing, 'no-referrer');

        // 5. Plain-HTTP auf Ping-Host -> 426 inkl. Security-Header
        $plainHttpPing = $app->handle($factory->createServerRequest('GET', 'http://hb.example.test/cron/security-headers-probe'));
        self::assertSame(426, $plainHttpPing->getStatusCode());
        self::assertSame('', $plainHttpPing->getHeaderLine('Location'));
        $this->assertBaselineSecurityHeaders($plainHttpPing, 'no-referrer');

        // 6. Unbekannte Route über ErrorMiddleware -> 404 inkl. Security-Header & UTF-8-Charset
        $notFound = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/gibt-es-nicht'));
        self::assertSame(404, $notFound->getStatusCode());
        self::assertStringContainsString('charset=UTF-8', $notFound->getHeaderLine('Content-Type'));
        $this->assertBaselineSecurityHeaders($notFound, 'same-origin');

        // 7. TRACE-Methode -> 405 inkl. Security-Header
        $trace = $app->handle($factory->createServerRequest('TRACE', 'https://ops.example.test/dashboard'));
        self::assertSame(405, $trace->getStatusCode());
        $this->assertBaselineSecurityHeaders($trace, 'same-origin');
    }

    public function testSlimPsr7HardeningAcceptsCookieHelperHeadersAndRejectsInjections(): void
    {
        $config = $this->createConfig(requireHttps: true);
        $cookieHelper = new CookieHelper($config);
        $middleware = new SecurityHeadersMiddleware($config, new HostPolicy($config));

        $handler = new class ($cookieHelper) implements RequestHandlerInterface {
            public function __construct(private readonly CookieHelper $cookieHelper)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $response = (new ResponseFactory())
                    ->createResponse(200)
                    ->withHeader('Content-Type', 'text/html')
                    ->withAddedHeader('Set-Cookie', $this->cookieHelper->buildSessionCookieHeader('a1b2c3d4e5f6', 3600));

                return $this->cookieHelper->attachLogoutHeaders($response);
            }
        };

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://ops.example.test/account');
        $response = $middleware->process($request, $handler);
        $setCookies = $response->getHeader('Set-Cookie');

        self::assertNotEmpty($setCookies);
        self::assertStringContainsString(CookieHelper::PROD_SESSION_COOKIE . '=a1b2c3d4e5f6', $setCookies[0]);
        self::assertSame(CookieHelper::CLEAR_SITE_DATA_VALUE, $response->getHeaderLine('Clear-Site-Data'));

        // slim/psr7 1.9.0: CRLF-Header-Injection muss hart mit InvalidArgumentException abgewiesen werden
        $crlfRejected = false;
        try {
            (new ResponseFactory())->createResponse(200)->withHeader('X-Test', "ok\r\nX-Injected: 1");
        } catch (InvalidArgumentException) {
            $crlfRejected = true;
        }
        self::assertTrue($crlfRejected, 'CRLF-Header-Injection muss durch slim/psr7 abgewiesen werden.');

        // slim/psr7 1.9.0: Cookie-Attribut-Injection (Semikolon/Steuerzeichen in path/domain) wird abgewiesen
        foreach (['path' => '/; Domain=evil.test', 'domain' => "example.test\r\n; Secure"] as $attr => $maliciousValue) {
            $cookies = new Cookies();
            $cookies->set('probe', ['value' => '1', $attr => $maliciousValue]);

            $cookieInjectionRejected = false;
            try {
                $cookies->toHeaders();
            } catch (InvalidArgumentException) {
                $cookieInjectionRejected = true;
            }
            self::assertTrue($cookieInjectionRejected, sprintf('Cookie-Attribut-Injection in "%s" muss abgewiesen werden.', $attr));
        }
    }

    private function assertBaselineSecurityHeaders(
        ResponseInterface $response,
        string $expectedReferrerPolicy,
    ): void {
        self::assertSame('max-age=31536000; includeSubDomains', $response->getHeaderLine('Strict-Transport-Security'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame($expectedReferrerPolicy, $response->getHeaderLine('Referrer-Policy'));
        self::assertSame('require-corp', $response->getHeaderLine('Cross-Origin-Embedder-Policy'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $response->getHeaderLine('Cache-Control'));

        $csp = $response->getHeaderLine('Content-Security-Policy');
        self::assertStringContainsString("object-src 'none'", $csp);
        self::assertStringContainsString("base-uri 'none'", $csp);
        self::assertStringContainsString("frame-ancestors 'none'", $csp);
        self::assertStringNotContainsString('unsafe-inline', $csp);
    }

    private function createConfig(bool $requireHttps): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => false,
                'require_https' => $requireHttps,
            ],
        ]);
    }
}
