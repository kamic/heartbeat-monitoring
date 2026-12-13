<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Http\HostPolicy;
use App\Http\Middleware\ErrorHandlerMiddleware;
use App\Http\Middleware\SecurityHeadersMiddleware;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Slim\Exception\HttpForbiddenException;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use Stringable;

/**
 * Deterministische Tests für `ErrorHandlerMiddleware` (T1.4 / ASVS V16.2.5, V16.4.1, V16.5.1–V16.5.3).
 */
final class ErrorHandlerMiddlewareTest extends TestCase
{
    private const string VALID_MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    public function testUnhandledExceptionReturnsGenericHtmlOnUiAndMasksSecretsInLogs(): void
    {
        $config = $this->createConfig();
        $app = ApplicationFactory::create($config);

        $app->get('/boom', function (ServerRequestInterface $request, ResponseInterface $response): ResponseInterface {
            throw new RuntimeException("SQLSTATE[42000] password=supergeheim Bearer tokenXYZ999\r\nINJECTED");
        });

        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://ops.example.test/boom');
        $response = $app->handle($request);

        // Generische 500-Antwort ohne interne Daten oder Stacktraces (ASVS V16.5.1)
        self::assertSame(500, $response->getStatusCode());
        self::assertSame('text/html; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $response->getHeaderLine('Cache-Control'));

        $body = (string) $response->getBody();
        self::assertStringContainsString('Ein interner Fehler ist aufgetreten.', $body);
        self::assertStringNotContainsString('SQLSTATE', $body);
        self::assertStringNotContainsString('supergeheim', $body);
        self::assertStringNotContainsString('tokenXYZ999', $body);
        self::assertStringNotContainsString('RuntimeException', $body);
        self::assertStringNotContainsString(__FILE__, $body);
        self::assertStringNotContainsString('Stack trace', $body);

        // Monolog-Log enthält maskierten Eintrag ohne Klartext-Secrets und ohne CRLF
        /** @var Logger $logger */
        $logger = $app->getContainer()->get(\Psr\Log\LoggerInterface::class);
        $handlers = $logger->getHandlers();
        self::assertInstanceOf(TestHandler::class, $handlers[0]);

        $records = $handlers[0]->getRecords();
        self::assertCount(1, $records);
        self::assertSame(Level::Error, $records[0]->level);

        $loggedMessage = is_string($records[0]->context['exception_message'] ?? null)
            ? $records[0]->context['exception_message']
            : '';
        self::assertStringNotContainsString('supergeheim', $loggedMessage);
        self::assertStringNotContainsString('tokenXYZ999', $loggedMessage);
        self::assertStringNotContainsString("\r", $loggedMessage);
        self::assertStringNotContainsString("\n", $loggedMessage);
        self::assertStringContainsString('[REDACTED]', $loggedMessage);
    }

    public function testPingHostExceptionReturnsGenericJsonWithoutStacktrace(): void
    {
        $config = $this->createConfig();
        $app = ApplicationFactory::create($config);

        $app->post('/api/v1/heartbeat', function (ServerRequestInterface $request, ResponseInterface $response): ResponseInterface {
            throw new RuntimeException('Datenbank-Passwort xyz');
        });

        $request = (new ServerRequestFactory())->createServerRequest('POST', 'https://hb.example.test/api/v1/heartbeat');
        $response = $app->handle($request);

        self::assertSame(500, $response->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $response->getHeaderLine('Content-Type'));

        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true);
        self::assertIsArray($decoded);
        self::assertSame(500, $decoded['status']);
        self::assertSame('Ein interner Fehler ist aufgetreten.', $decoded['error']);
        self::assertIsString($decoded['error_id']);
        self::assertStringNotContainsString('Datenbank-Passwort', (string) $response->getBody());
    }

    public function testHttpForbiddenExceptionReturns403WithGenericMessage(): void
    {
        $config = $this->createConfig();
        $testHandler = new TestHandler(Level::Debug);
        $middleware = new ErrorHandlerMiddleware(
            new HostPolicy($config),
            new ResponseFactory(),
            new Logger('test', [$testHandler]),
        );

        $handler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new HttpForbiddenException($request, 'Interner Grund: Benutzer 9 fehlt Standort 14');
            }
        };

        $request = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/locations/14')
            ->withHeader('Accept', 'application/json');
        $response = $middleware->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertStringContainsString('Zugriff verweigert.', (string) $response->getBody());
        self::assertStringNotContainsString('Benutzer 9', (string) $response->getBody());
        self::assertCount(1, $testHandler->getRecords());
        self::assertSame(Level::Warning, $testHandler->getRecords()[0]->level);
    }

    public function testFailClosedEvenWhenLoggerThrowsException(): void
    {
        $config = $this->createConfig();
        $brokenLogger = new class () extends AbstractLogger {
            /**
             * @param array<mixed> $context
             */
            public function log(mixed $level, string|Stringable $message, array $context = []): void
            {
                throw new RuntimeException('Disk full – Logger defekt!');
            }
        };

        $middleware = new ErrorHandlerMiddleware(
            new HostPolicy($config),
            new ResponseFactory(),
            $brokenLogger,
        );

        $failingHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new RuntimeException('Ursprünglicher Fehler');
            }
        };

        $request = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/')
            ->withHeader('Accept', 'text/plain');
        $response = $middleware->process($request, $failingHandler);

        self::assertSame(500, $response->getStatusCode());
        self::assertSame('text/plain; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertStringContainsString('Ein interner Fehler ist aufgetreten.', (string) $response->getBody());
        self::assertStringNotContainsString('Disk full', (string) $response->getBody());
    }

    private function createConfig(): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'test',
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
}
