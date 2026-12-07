<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use App\Config\BootstrapConfig;
use App\Http\HostPolicy;
use App\Http\HostZone;
use App\Http\Middleware\HostIsolationMiddleware;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Deterministische Tests für `HostIsolationMiddleware` und `HostPolicy` (T1.2).
 *
 * Verifiziert OWASP ASVS 5.0.0 V3.5.4, V4.1.2, V4.1.3 und V13.4.4.
 */
final class HostIsolationMiddlewareTest extends TestCase
{
    private const string VALID_MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    public function testBootstrapConfigRejectsIdenticalHostsInTwoSubdomainMode(): void
    {
        $this->expectException(InvalidArgumentException::class);

        BootstrapConfig::fromArray([
            'environment' => 'production',
            'debug' => false,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'same.example.test',
                'ping_host' => 'same.example.test',
                'single_host_mode' => false,
                'require_https' => true,
            ],
        ]);
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function pingAndCronPathsProvider(): iterable
    {
        yield 'healthchecks uuid' => ['/ping/550e8400-e29b-41d4-a716-446655440000'];
        yield 'healthchecks slug' => ['/ping/secretkey123/nas-backup/fail'];
        yield 'uptime kuma push' => ['/api/push/token123'];
        yield 'custom json heartbeat' => ['/api/v1/heartbeat'];
        yield 'generic webhook' => ['/webhook/token123'];
        yield 'external cron endpoint' => ['/cron/run'];
        yield 'double slash bypass attempt' => ['//ping/550e8400-e29b-41d4-a716-446655440000'];
        yield 'uppercase bypass attempt' => ['/PING/550e8400-e29b-41d4-a716-446655440000'];
    }

    #[DataProvider('pingAndCronPathsProvider')]
    public function testPingAndCronRoutesReturn404OnUiHost(string $path): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $httpsRequest = (new ServerRequestFactory())->createServerRequest('GET', 'https://ops.example.test' . $path);
        $httpsResponse = $middleware->process($httpsRequest, $handler);

        self::assertSame(404, $httpsResponse->getStatusCode());
        self::assertFalse($handler->called);

        // Auch über Klartext-HTTP darf ein Ping-Pfad auf dem UI-Host niemals umleiten (ASVS V4.1.2).
        $httpRequest = (new ServerRequestFactory())->createServerRequest('GET', 'http://ops.example.test' . $path);
        $httpResponse = $middleware->process($httpRequest, $handler);

        self::assertSame(404, $httpResponse->getStatusCode());
        self::assertSame('', $httpResponse->getHeaderLine('Location'));
        self::assertFalse($handler->called);
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function uiPathsProvider(): iterable
    {
        yield 'dashboard root' => ['/'];
        yield 'login page' => ['/login'];
        yield 'setup wizard' => ['/setup'];
        yield 'locations detail' => ['/locations/1'];
        yield 'devices detail' => ['/devices/42'];
        yield 'help page' => ['/help'];
        yield 'similar prefix not ping' => ['/ping-help'];
        yield 'similar prefix not api' => ['/api-docs'];
    }

    #[DataProvider('uiPathsProvider')]
    public function testUiRoutesReturn404OnPingHost(string $path): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://hb.example.test' . $path);
        $response = $middleware->process($request, $handler);

        self::assertSame(404, $response->getStatusCode());
        self::assertFalse($handler->called);
    }

    public function testPlainHttpOnPingHostReturns426WithoutRedirect(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'http://hb.example.test/ping/test-uuid');
        $response = $middleware->process($request, $handler);

        self::assertSame(426, $response->getStatusCode());
        self::assertSame('TLS/1.2', $response->getHeaderLine('Upgrade'));
        self::assertSame('Upgrade', $response->getHeaderLine('Connection'));
        self::assertSame('', $response->getHeaderLine('Location'));
        self::assertSame('text/plain; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertFalse($handler->called);
    }

    public function testSpoofedForwardedProtoHeaderCannotBypassHttpsCheckOnPingHost(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        // ASVS V4.1.3: Clientseitig gefälschte X-Forwarded-Proto-Header müssen ignoriert werden.
        $request = (new ServerRequestFactory())
            ->createServerRequest('POST', 'http://hb.example.test/cron/run')
            ->withHeader('X-Forwarded-Proto', 'https')
            ->withHeader('X-Forwarded-Ssl', 'on')
            ->withHeader('Forwarded', 'proto=https');

        $response = $middleware->process($request, $handler);

        self::assertSame(426, $response->getStatusCode());
        self::assertFalse($handler->called);
    }

    public function testServerHttpsParamIsRecognizedAsSecure(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $request = (new ServerRequestFactory())->createServerRequest(
            'POST',
            'http://hb.example.test/cron/run',
            ['HTTPS' => 'on'],
        );

        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->called);
        self::assertSame(HostZone::Ping, $handler->capturedZone);
    }

    public function testPingHostStripsSetCookieHeaders(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new ResponseFactory())
                    ->createResponse(200)
                    ->withHeader('Set-Cookie', '__Host-hb_session=leak; Path=/; Secure; HttpOnly')
                    ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
            }
        };

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://hb.example.test/ping/test-uuid');
        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    public function testPlainHttpOnUiHostRedirectsToConfiguredHttpsHost(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $getRequest = (new ServerRequestFactory())->createServerRequest('GET', 'http://ops.example.test/locations/3?tab=devices');
        $getResponse = $middleware->process($getRequest, $handler);

        self::assertSame(301, $getResponse->getStatusCode());
        self::assertSame('https://ops.example.test/locations/3?tab=devices', $getResponse->getHeaderLine('Location'));
        self::assertFalse($handler->called);

        $postRequest = (new ServerRequestFactory())->createServerRequest('POST', 'http://ops.example.test/login');
        $postResponse = $middleware->process($postRequest, $handler);

        self::assertSame(308, $postResponse->getStatusCode());
        self::assertSame('https://ops.example.test/login', $postResponse->getHeaderLine('Location'));
        self::assertFalse($handler->called);
    }

    public function testValidHttpsUiRequestPassesThroughWithUiZone(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://OPS.EXAMPLE.TEST/');
        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->called);
        self::assertSame(HostZone::Ui, $handler->capturedZone);
    }

    public function testUnknownHostReturns404(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://unbekannt.example.net/');
        $response = $middleware->process($request, $handler);

        self::assertSame(404, $response->getStatusCode());
        self::assertFalse($handler->called);
    }

    public function testTraceAndTrackMethodsAreRejectedWith405(): void
    {
        $middleware = $this->createMiddleware($this->createTwoSubdomainConfig());
        $handler = $this->createSpyHandler();

        foreach (['TRACE', 'TRACK'] as $method) {
            $request = (new ServerRequestFactory())->createServerRequest($method, 'https://ops.example.test/');
            $response = $middleware->process($request, $handler);

            self::assertSame(405, $response->getStatusCode());
            self::assertFalse($handler->called);
        }
    }

    public function testSingleHostDevModeAllowsBothZonesAndStillEnforces426WhenHttpsRequired(): void
    {
        $config = BootstrapConfig::fromArray([
            'environment' => 'development',
            'debug' => true,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'dev.example.test',
                'ping_host' => 'dev.example.test',
                'single_host_mode' => true,
                'require_https' => true,
            ],
        ]);
        $middleware = $this->createMiddleware($config);

        $uiHandler = $this->createSpyHandler();
        $uiResponse = $middleware->process(
            (new ServerRequestFactory())->createServerRequest('GET', 'https://dev.example.test/'),
            $uiHandler,
        );
        self::assertSame(200, $uiResponse->getStatusCode());
        self::assertSame(HostZone::Ui, $uiHandler->capturedZone);

        $pingHandler = $this->createSpyHandler();
        $pingHttpsResponse = $middleware->process(
            (new ServerRequestFactory())->createServerRequest('GET', 'https://dev.example.test/ping/abc'),
            $pingHandler,
        );
        self::assertSame(200, $pingHttpsResponse->getStatusCode());
        self::assertSame(HostZone::Ping, $pingHandler->capturedZone);

        $pingHttpHandler = $this->createSpyHandler();
        $pingHttpResponse = $middleware->process(
            (new ServerRequestFactory())->createServerRequest('GET', 'http://dev.example.test/ping/abc'),
            $pingHttpHandler,
        );
        self::assertSame(426, $pingHttpResponse->getStatusCode());
        self::assertFalse($pingHttpHandler->called);
    }

    private function createTwoSubdomainConfig(): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'production',
            'debug' => false,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => false,
                'require_https' => true,
            ],
        ]);
    }

    private function createMiddleware(BootstrapConfig $config): HostIsolationMiddleware
    {
        return new HostIsolationMiddleware(
            config: $config,
            hostPolicy: new HostPolicy($config),
            responseFactory: new ResponseFactory(),
        );
    }

    /**
     * @return RequestHandlerInterface&object{called: bool, capturedZone: HostZone|null}
     */
    private function createSpyHandler(): RequestHandlerInterface
    {
        return new class () implements RequestHandlerInterface {
            public bool $called = false;

            public ?HostZone $capturedZone = null;

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->called = true;
                $zone = $request->getAttribute(HostIsolationMiddleware::ATTRIBUTE_HOST_ZONE);
                $this->capturedZone = $zone instanceof HostZone ? $zone : null;

                $response = (new ResponseFactory())
                    ->createResponse(200)
                    ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
                $response->getBody()->write('ok');

                return $response;
            }
        };
    }
}
