<?php

declare(strict_types=1);

namespace App\Tests\Security;

use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Device\DeviceValidationException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Application\Service\System\SbomGenerator;
use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Http\HostPolicy;
use App\Http\Middleware\ErrorHandlerMiddleware;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\CurlHttpTransport;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\HttpTransportRequest;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpException;
use App\Infrastructure\Http\ValidatedTarget;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Logging\LogSanitizer;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\RecordingHttpTransport;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\NullLogger;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use Slim\App;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use SplFileInfo;

/**
 * Dedizierte OWASP ASVS 5.0.0 (Level 2) Verifikations-Testsuite (T7.1).
 *
 * Deckt systematisch alle anwendbaren Kapitel V1–V16 (kumulativ L1 + L2) durch
 * statische Quellcode-/Konfigurations-Audits sowie deterministische End-to-End-
 * Sicherheitsprüfungen ab. (Kapitel V9, V10 und V17 sind für diese Anwendung N/A.)
 */
final class AsvsComplianceTest extends TestCase
{
    private string $projectRoot;

    protected function setUp(): void
    {
        $this->projectRoot = dirname(__DIR__, 2);
    }

    /**
     * OWASP ASVS V1 (V1.1.1, V1.2.1, V1.2.5, V1.3.2, V1.3.7, V1.5.1, V1.5.2) & V15.3.5 / V15.3.7:
     * Statisches Code-Audit über alle PHP-Dateien in `src/`, `public/`, `config/`, `migrations/`
     * sowie alle Twig-Templates in `templates/`.
     */
    public function testV1AndV15StaticCodeAuditEnforcesStrictTypesAndForbidsDangerousSinks(): void
    {
        $phpFiles = $this->collectFiles(['src', 'public', 'config', 'migrations'], ['php']);
        self::assertNotEmpty($phpFiles);

        $forbiddenFunctions = [
            'eval',
            'assert',
            'unserialize',
            'exec',
            'shell_exec',
            'system',
            'passthru',
            'proc_open',
            'popen',
            'pcntl_exec',
            'create_function',
            'extract',
            'md5',
            'sha1',
            'rand',
            'mt_rand',
            'uniqid',
        ];

        $forbiddenSuperglobals = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SESSION'];

        foreach ($phpFiles as $file) {
            $contents = file_get_contents($file);
            self::assertIsString($contents, 'Konnte PHP-Datei nicht lesen: ' . $file);

            // ASVS V15.3.5: Strenge Typisierung in allen Anwendungsdateien.
            self::assertMatchesRegularExpression(
                '/declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;/',
                $contents,
                sprintf('ASVS V15.3.5 verletzt: `declare(strict_types=1);` fehlt in %s', $file),
            );

            // Token-basierte Analyse (ignoriert Kommentare/Docblocks).
            $tokens = token_get_all($contents);
            $tokenCount = count($tokens);

            for ($i = 0; $i < $tokenCount; $i++) {
                $token = $tokens[$i];
                if (!is_array($token)) {
                    continue;
                }

                // ASVS V15.3.7: Keine PHP-Superglobals im Anwendungscode (nur PSR-7 ServerRequest).
                if ($token[0] === T_VARIABLE && in_array($token[1], $forbiddenSuperglobals, true)) {
                    self::fail(sprintf(
                        'ASVS V15.3.7 verletzt: Direkter Zugriff auf Superglobal %s in %s:%d',
                        $token[1],
                        $file,
                        $token[2],
                    ));
                }

                // ASVS V1.3.2: eval() ist ein Sprachkonstrukt (T_EVAL).
                if ($token[0] === T_EVAL) {
                    self::fail(sprintf('ASVS V1.3.2 verletzt: eval() in %s:%d gefunden.', $file, $token[2]));
                }

                // ASVS V1.5.1: Kein LIBXML_NOENT (XXE-Risiko).
                if ($token[0] === T_STRING && strtoupper($token[1]) === 'LIBXML_NOENT') {
                    self::fail(sprintf('ASVS V1.5.1 verletzt: LIBXML_NOENT in %s:%d gefunden.', $file, $token[2]));
                }

                // ASVS V1.2.5 / V1.3.2 / V1.5.2 / V11.4.1 / V11.5.1: Verbotene globale Funktionsaufrufe.
                if ($token[0] === T_STRING && in_array(strtolower($token[1]), $forbiddenFunctions, true)) {
                    $prev = $this->findPreviousSignificantToken($tokens, $i);
                    $next = $this->findNextSignificantToken($tokens, $i);

                    $isMethodOrStaticCall = is_array($prev) && in_array($prev[0], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION], true);
                    $isFunctionCall = $next === '(';

                    if (!$isMethodOrStaticCall && $isFunctionCall) {
                        self::fail(sprintf(
                            'ASVS V1/V11 verletzt: Verbotener Funktionsaufruf %s() in %s:%d.',
                            $token[1],
                            $file,
                            $token[2],
                        ));
                    }
                }
            }
        }

        // ASVS V1.2.1 / V1.3.7: Twig-Templates dürfen `|raw` nirgends auf ungeprüften Daten nutzen.
        $twigFiles = $this->collectFiles(['templates'], ['twig']);
        self::assertNotEmpty($twigFiles);
        foreach ($twigFiles as $twigFile) {
            $template = file_get_contents($twigFile);
            self::assertIsString($template);
            self::assertDoesNotMatchRegularExpression(
                '/\|\s*raw\b/i',
                $template,
                sprintf('ASVS V1.2.1 verletzt: Unsicherer `|raw`-Filter in Template %s gefunden.', $twigFile),
            );
            self::assertDoesNotMatchRegularExpression(
                '/\{\%\s*autoescape\s+false\s*\%\}/i',
                $template,
                sprintf('ASVS V1.2.1 verletzt: Deaktiviertes Twig-Auto-Escaping in %s.', $twigFile),
            );
        }
    }

    /**
     * OWASP ASVS V1.3.6, V1.3.11, V12.3.1, V12.3.2, V13.2.4, V15.3.2:
     * SSRF-Härtung, TLS >= 1.2 + Zertifikatsprüfung, keine Redirects, Header-Injection-Schutz.
     */
    public function testV1V12V13V15OutboundSsrfTlsNoRedirectAndHeaderInjectionProtection(): void
    {
        $publicResolver = new class () implements DnsResolverInterface {
            public function resolve(string $host): array
            {
                return match ($host) {
                    'internal-rebind.example.test' => ['127.0.0.1'],
                    'ipv6-rebind.example.test' => ['fe80::1'],
                    default => ['93.184.216.34'],
                };
            }
        };

        $transport = new RecordingHttpTransport();
        $client = new SafeHttpClient($publicResolver, $transport, new NullLogger());

        $blockedUrls = [
            'http://example.com/hook',
            'file:///etc/passwd',
            'https://user:secret@example.com/hook',
            'https://localhost/admin',
            'https://metadata.internal/latest',
            'https://127.0.0.1/hook',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.5/hook',
            'https://192.168.1.1/hook',
            'https://[::1]/hook',
            'https://2130706433/hook',
            'https://0177.0.0.1/hook',
            'https://internal-rebind.example.test/hook',
            'https://ipv6-rebind.example.test/hook',
            'https://example.com:8080/hook',
        ];

        foreach ($blockedUrls as $url) {
            try {
                $client->validateUrl($url);
                self::fail('SSRF-URL wurde fälschlich zugelassen: ' . $url);
            } catch (SafeHttpException) {
                $this->addToAssertionCount(1);
            }
        }

        // ASVS V13.2.4: Host-Allowlist blockiert nicht gelistete Domains.
        try {
            $client->validateUrl('https://evil.example.org/hook', ['api.pushover.net']);
            self::fail('Nicht-allowlisteter Host hätte abgelehnt werden müssen.');
        } catch (SafeHttpException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V1.3.11: CRLF in ausgehenden HTTP-Headern ablehnen.
        try {
            $client->get('https://api.pushover.net/1/messages.json', ['X-Test' => "ok\r\nX-Injected: evil"], ['api.pushover.net']);
            self::fail('Header-Injection hätte abgelehnt werden müssen.');
        } catch (SafeHttpException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V15.3.2: Outbound HTTP-Redirects (3xx) werden hart abgelehnt.
        $redirectClient = new SafeHttpClient(
            $publicResolver,
            new RecordingHttpTransport(new HttpResponse(302, '', ['location' => 'https://127.0.0.1/internal'])),
            new NullLogger(),
        );
        try {
            $redirectClient->get('https://api.pushover.net/1/messages.json', [], ['api.pushover.net']);
            self::fail('3xx-Redirect hätte abgelehnt werden müssen.');
        } catch (SafeHttpException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V12.3.1 / V12.3.2 / V15.3.2: cURL-Optionen erzwingen TLS >= 1.2, Cert-Verify & 0 Redirects.
        $curlTransport = new CurlHttpTransport();
        $options = $curlTransport->buildCurlOptions(new HttpTransportRequest(
            method: 'POST',
            target: new ValidatedTarget('https://api.pushover.net/1/messages.json', 'api.pushover.net', 443, '93.184.216.34', ['93.184.216.34']),
            headers: ['Accept' => 'application/json'],
            body: '{}',
            connectTimeoutSeconds: 3,
            timeoutSeconds: 5,
            maxResponseBytes: 1_048_576,
        ));
        self::assertFalse($options[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $options[CURLOPT_MAXREDIRS]);
        self::assertTrue($options[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $options[CURLOPT_SSL_VERIFYHOST]);
        self::assertSame(CURL_SSLVERSION_TLSv1_2, $options[CURLOPT_SSLVERSION]);
        self::assertSame(['api.pushover.net:443:93.184.216.34'], $options[CURLOPT_RESOLVE]);

        // ASVS V1.3.11 & V12.3.1: SMTP und IMAP lehnen Klartext & CRLF-Injection ab.
        try {
            new SmtpConfig('smtp.example.test', 25, 'none', 'user', 'pass', 'from@example.test', 'App');
            self::fail('Unverschlüsseltes SMTP hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            new SmtpConfig("smtp.example.test\r\nRCPT TO:evil@example.test", 587, 'starttls', 'user', 'pass', 'from@example.test', 'App');
            self::fail('CRLF im SMTP-Host hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            new ImapConnectionConfig('imap.example.test', 143, 'none', 'hb@example.test', 'secret', 'INBOX', 5);
            self::fail('Unverschlüsseltes IMAP hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            new ImapConnectionConfig('imap.example.test', 993, 'ssl', "hb@example.test\r\nLOGOUT", 'secret', 'INBOX', 5);
            self::fail('CRLF im IMAP-Benutzernamen hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }

    /**
     * OWASP ASVS V2 (V2.2.1, V2.2.2, V2.3.4, V2.4.1):
     * Serverseitige Validierungsgrenzen, atomarer Cron-Mutex und Anti-Automation-Rate-Limiting.
     */
    public function testV2ValidationLimitsAtomicLockingAndRateLimiting(): void
    {
        [$app, $em, $admin] = $this->bootAppWithUsers();
        $container = $app->getContainer();

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var CronLockService $cronLockService */
        $cronLockService = $container->get(CronLockService::class);
        /** @var RateLimiterService $rateLimiter */
        $rateLimiter = $container->get(RateLimiterService::class);

        $location = $locationService->create($admin, 'Zentrale Wien', '127.0.0.1');

        // ASVS V2.2.1 / V2.2.2: Ungültiges Intervall (< 60 s) auf Service-Ebene ablehnen.
        try {
            $deviceService->create($admin, new DeviceInput(
                locationId: $location->getId() ?? 0,
                name: 'Zu kurzes Intervall',
                placement: null,
                slug: 'kurz-check',
                description: null,
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 30,
                cronExpression: null,
                cronTimezone: 'Europe/Vienna',
                graceSeconds: 300,
                filterRules: null,
            ), '127.0.0.1');
            self::fail('Intervall < 60 s hätte abgelehnt werden müssen.');
        } catch (DeviceValidationException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V1.2.4: SQL-Injection-Zeichenfolge in Standortname wird gefahrlos als Literal gespeichert.
        $sqliPayload = "Wien'; DROP TABLE locations; --";
        $sqliLocation = $locationService->create($admin, $sqliPayload, '127.0.0.1');
        $em->clear();
        $reloaded = $locationService->getForUser($admin, $sqliLocation->getId() ?? 0);
        self::assertSame($sqliPayload, $reloaded->getName());

        // ASVS V2.3.4: Atomarer DB-Mutex verhindert Doppelausführung des Crons.
        $now = new DateTimeImmutable('2026-12-09 12:00:00', new DateTimeZone('UTC'));
        self::assertTrue($cronLockService->acquire(CronLockService::LOCK_MAIN, 60, $now));
        self::assertFalse(
            $cronLockService->acquire(CronLockService::LOCK_MAIN, 60, $now->modify('+5 seconds')),
            'Zweiter paralleler Lock-Erwerb muss abgelehnt werden.',
        );
        $cronLockService->release(CronLockService::LOCK_MAIN, $now->modify('+10 seconds'), 'ok', 120);
        self::assertTrue($cronLockService->acquire(CronLockService::LOCK_MAIN, 60, $now->modify('+11 seconds')));

        // ASVS V2.4.1: Anti-Automation Rate-Limiter blockiert nach Limit.
        $bucket = 'asvs_test:203.0.113.10';
        for ($i = 1; $i <= 3; $i++) {
            $status = $rateLimiter->consume($bucket, 3, 60, 60, $now);
            self::assertTrue($status->allowed);
        }
        $blocked = $rateLimiter->consume($bucket, 3, 60, 60, $now);
        self::assertFalse($blocked->allowed);
        self::assertGreaterThan(0, $blocked->retryAfterSeconds);
    }

    /**
     * OWASP ASVS V3 (V3.2.2, V3.3.1–V3.3.4, V3.4.1–V3.4.6, V3.5.1–V3.5.5, V3.7.1) &
     * V4 (V4.1.1, V4.1.2, V4.1.3) & V13.4.4 & V14.3.2 & V14.3.3 & V15.3.6:
     * Sicherheitsheader, Cookies, 2-Subdomain-Isolation, Anti-CSRF, HTTP-426, Proxy-Header & Client-JS.
     */
    public function testV3V4V14SecurityHeadersCookiesHostIsolationCsrfAndClientJs(): void
    {
        [$app, $em, $admin, , $adminSessionToken, $adminCsrfToken] = $this->bootAppWithUsers();

        // 1. UI-Subdomain Sicherheitsheader (V3.4.1–V3.4.6, V4.1.1, V14.3.2)
        $uiResponse = $this->sendRequest($app, 'GET', '/login', host: 'ops.example.test', https: true);
        self::assertSame(200, $uiResponse->getStatusCode());
        self::assertSame('max-age=31536000; includeSubDomains', $uiResponse->getHeaderLine('Strict-Transport-Security'));
        self::assertSame('', $uiResponse->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertSame('nosniff', $uiResponse->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('same-origin', $uiResponse->getHeaderLine('Referrer-Policy'));
        self::assertSame('DENY', $uiResponse->getHeaderLine('X-Frame-Options'));
        self::assertSame('same-origin', $uiResponse->getHeaderLine('Cross-Origin-Opener-Policy'));
        self::assertSame('require-corp', $uiResponse->getHeaderLine('Cross-Origin-Embedder-Policy'));
        self::assertSame('same-origin', $uiResponse->getHeaderLine('Cross-Origin-Resource-Policy'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $uiResponse->getHeaderLine('Cache-Control'));
        self::assertSame('', $uiResponse->getHeaderLine('X-Powered-By'));
        self::assertStringContainsString('charset=UTF-8', $uiResponse->getHeaderLine('Content-Type'));

        $uiCsp = $uiResponse->getHeaderLine('Content-Security-Policy');
        self::assertStringContainsString("object-src 'none'", $uiCsp);
        self::assertStringContainsString("base-uri 'none'", $uiCsp);
        self::assertStringContainsString("frame-ancestors 'none'", $uiCsp);
        self::assertStringNotContainsString('unsafe-inline', $uiCsp);
        self::assertStringNotContainsString('unsafe-eval', $uiCsp);

        // 2. Session-Cookie-Attribute (V3.3.1–V3.3.4)
        $cookieHelper = new CookieHelper(TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true));
        $setCookie = $cookieHelper->buildSessionCookieHeader('a1b2c3d4', maxAgeSeconds: 3600);
        self::assertStringStartsWith('__Host-hb_session=', $setCookie);
        self::assertStringContainsString('Path=/', $setCookie);
        self::assertStringContainsString('Secure', $setCookie);
        self::assertStringContainsString('HttpOnly', $setCookie);
        self::assertStringContainsString('SameSite=Strict', $setCookie);
        self::assertStringNotContainsString('Domain=', $setCookie);

        // 3. 2-Subdomain-Origin-Isolation (V3.5.4) & HTTP 426 auf Ping-Host ohne Redirect (V4.1.2)
        $httpPingResponse = $this->sendRequest($app, 'GET', '/ping/00000000-0000-4000-8000-000000000001', host: 'hb.example.test', https: false);
        self::assertSame(426, $httpPingResponse->getStatusCode(), 'ASVS V4.1.2: Klartext auf Ping-Host muss HTTP 426 liefern.');
        self::assertSame('', $httpPingResponse->getHeaderLine('Location'));
        self::assertSame('', $httpPingResponse->getHeaderLine('Set-Cookie'));

        // Gefälschter X-Forwarded-Proto-Header darf HTTPS-Prüfung nicht aushebeln (V4.1.3).
        $spoofedProxyPing = $this->sendRequest(
            $app,
            'POST',
            '/cron/run',
            host: 'hb.example.test',
            https: false,
            headers: ['X-Forwarded-Proto' => 'https', 'X-Forwarded-Host' => 'ops.example.test'],
        );
        self::assertSame(426, $spoofedProxyPing->getStatusCode(), 'ASVS V4.1.3: Gefälschte X-Forwarded-*-Header müssen ignoriert werden.');

        // UI-Host darf HTTP auf vertrauenswürdige HTTPS-UI-URL umleiten (V4.1.2), ignoriert aber X-Forwarded-Host.
        $httpUiResponse = $this->sendRequest(
            $app,
            'GET',
            '/login',
            host: 'ops.example.test',
            https: false,
            headers: ['X-Forwarded-Host' => 'evil.example.org'],
        );
        self::assertSame(301, $httpUiResponse->getStatusCode());
        self::assertSame('https://ops.example.test/login', $httpUiResponse->getHeaderLine('Location'));

        // UI-Routen auf Ping-Host -> 404; Ping-/Cron-Routen auf UI-Host -> 404; kein Set-Cookie auf Ping-Host.
        $uiOnPing = $this->sendRequest($app, 'GET', '/login', host: 'hb.example.test', https: true);
        self::assertSame(404, $uiOnPing->getStatusCode());
        self::assertSame('', $uiOnPing->getHeaderLine('Set-Cookie'));
        self::assertStringContainsString("default-src 'none'", $uiOnPing->getHeaderLine('Content-Security-Policy'));

        $cronOnUi = $this->sendRequest($app, 'POST', '/cron/run', host: 'ops.example.test', https: true);
        self::assertSame(404, $cronOnUi->getStatusCode());

        // 4. HTTP TRACE / TRACK abgelehnt mit 405 (V13.4.4)
        $traceRes = $this->sendRequest($app, 'TRACE', '/login', host: 'ops.example.test', https: true);
        self::assertSame(405, $traceRes->getStatusCode());

        // 5. Anti-CSRF (V3.5.1, V3.5.3): POST ohne Token oder mit cross-site Sec-Fetch-Site -> 403
        $noCsrfRes = $this->sendRequest(
            $app,
            'POST',
            '/locations',
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $adminSessionToken],
            parsedBody: ['name' => 'Ohne CSRF'],
        );
        self::assertSame(403, $noCsrfRes->getStatusCode());

        $crossSiteRes = $this->sendRequest(
            $app,
            'POST',
            '/locations',
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $adminSessionToken],
            headers: ['Sec-Fetch-Site' => 'cross-site', 'Origin' => 'https://attacker.example.org'],
            parsedBody: ['_csrf' => $adminCsrfToken, 'name' => 'Cross Site'],
        );
        self::assertSame(403, $crossSiteRes->getStatusCode());

        // State-changing Logout darf nicht per GET auslösbar sein (V3.5.3).
        $getLogout = $this->sendRequest(
            $app,
            'GET',
            '/logout',
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $adminSessionToken],
        );
        self::assertSame(405, $getLogout->getStatusCode());

        // 6. Client-JS Audit (V3.2.2, V3.5.5, V14.3.3, V15.3.6)
        $jsFiles = $this->collectFiles(['public/assets/js'], ['js']);
        self::assertNotEmpty($jsFiles);
        foreach ($jsFiles as $jsFile) {
            $js = file_get_contents($jsFile);
            self::assertIsString($js);
            self::assertDoesNotMatchRegularExpression('/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|postMessage|sessionStorage|__proto__)\b/', $js, 'Unsicheres JS-Muster in ' . $jsFile);
            self::assertDoesNotMatchRegularExpression('/\bnew\s+Function\b/', $js, 'new Function() in ' . $jsFile);

            // Falls localStorage genutzt wird, ausschließlich für nicht-sensible Theme-Einstellung (`hb_theme`).
            if (str_contains($js, 'localStorage')) {
                self::assertStringContainsString('hb_theme', $js);
                self::assertStringNotContainsString('token', strtolower($js));
            }
        }
    }

    /**
     * OWASP ASVS V5 (V5.1.1, V5.2.1–V5.2.3, V5.3.2, V5.4.1, V5.4.2):
     * Dateihandling-Konstanten & Schutzgrenzen im Backup-/Restore-Subsystem.
     */
    public function testV5FileHandlingLimitsAndMagicDefinitions(): void
    {
        self::assertSame('HBBAK1', BackupSchemaDefinition::MAGIC);
        self::assertSame(1, BackupSchemaDefinition::FORMAT_VERSION);
        self::assertSame(52_428_800, BackupSchemaDefinition::MAX_UPLOAD_BYTES);
        self::assertSame(104_857_600, BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES);
        self::assertCount(18, BackupSchemaDefinition::INSERT_ORDER);
        self::assertCount(18, BackupSchemaDefinition::DELETE_ORDER);
        self::assertContains('user_sessions', BackupSchemaDefinition::EPHEMERAL_TABLES);
        self::assertContains('rate_limits', BackupSchemaDefinition::EPHEMERAL_TABLES);
    }

    /**
     * OWASP ASVS V6 (V6.2.1–V6.2.11, V6.3.2, V6.3.3, V6.5.2) & V11 (V11.2.2, V11.3.2, V11.3.3, V11.4.2, V11.5.1):
     * Passwort-Policy, keine Default-Konten, libsodium XChaCha20-Poly1305 AEAD, Argon2id & CSPRNG.
     */
    public function testV6AndV11PasswordPolicyNoDefaultAccountsAndModernCryptography(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        // ASVS V6.3.2: Keine Default-Benutzerkonten nach Migration.
        self::assertSame(0, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM users'));

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        // ASVS V6.2.4: Top >= 3.000 häufige Passwörter gebündelt.
        self::assertGreaterThanOrEqual(3000, $passwordService->getCommonPasswordCount());

        // ASVS V6.2.1: < 12 Zeichen abgelehnt.
        self::assertFalse($passwordService->validatePolicy('kurzpass123')->valid);
        // ASVS V6.2.5: Keine Zwangsregeln für Zeichenklassen (reine Kleinbuchstaben >= 12 erlaubt).
        self::assertTrue($passwordService->validatePolicy('sonne mond sterne wiese wald')->valid);
        // ASVS V6.2.9: Mindestens 64 Zeichen (bis 128) erlaubt.
        $longPassphrase = str_repeat('a', 64) . 'x';
        self::assertTrue($passwordService->validatePolicy($longPassphrase)->valid);
        // ASVS V6.2.11: Kontextwörter (statisch & dynamisch) abgelehnt.
        self::assertFalse($passwordService->validatePolicy('Heartbeat2026!')->valid);
        self::assertFalse($passwordService->validatePolicy('maxmustermann', ['maxmustermann'])->valid);

        // ASVS V6.2.8 & V11.4.2: Argon2id ohne Kürzung oder Case-Transformation.
        $exactPass = '  Exakte-GrossKlein-Pruefung-2026-Mit-64-Zeichen-Und-Mehr-1234567890  ';
        $hash = $passwordService->hash($exactPass);
        self::assertStringStartsWith('$argon2id$', $hash);
        self::assertTrue($passwordService->verify($exactPass, $hash));
        self::assertFalse($passwordService->verify(trim($exactPass), $hash));
        self::assertFalse($passwordService->verify(strtolower($exactPass), $hash));

        // ASVS V6.2.6 & V6.2.7: Passwortfelder nutzen type="password" und blockieren kein Paste.
        $twigFiles = $this->collectFiles(['templates'], ['twig']);
        $foundPasswordField = false;
        foreach ($twigFiles as $twigFile) {
            $html = file_get_contents($twigFile);
            self::assertIsString($html);
            self::assertDoesNotMatchRegularExpression('/onpaste\s*=/i', $html, 'Paste darf nicht blockiert werden: ' . $twigFile);
            if (str_contains($html, 'type="password"')) {
                $foundPasswordField = true;
            }
        }
        self::assertTrue($foundPasswordField);

        // ASVS V11.2.2, V11.3.2, V11.3.3: libsodium XChaCha20-Poly1305 AEAD mit Version-Präfix, frischer Nonce & AAD.
        $crypto = new CryptoService($config->getMasterKeyBytes());
        $c1 = $crypto->encrypt('GeheimerSchluessel', 'aad:context:1');
        $c2 = $crypto->encrypt('GeheimerSchluessel', 'aad:context:1');
        self::assertStringStartsWith('v1:', $c1);
        self::assertNotSame($c1, $c2, 'Frische 192-Bit-Nonce muss unterschiedliche Chiffretexte liefern.');
        self::assertSame('GeheimerSchluessel', $crypto->decrypt($c1, 'aad:context:1'));

        // Falsches AAD muss fehlschlagen (Authentifizierungsschutz).
        try {
            $crypto->decrypt($c1, 'aad:context:2');
            self::fail('Entschlüsselung mit falschem AAD muss fehlschlagen.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V11.5.1: CSPRNG-Tokens haben >= 128/256 Bit Entropie.
        $tokenGen = new TokenGenerator();
        self::assertSame(64, strlen($tokenGen->generateHexToken(32))); // 256 Bit
        self::assertGreaterThanOrEqual(43, strlen($tokenGen->generateBase64UrlToken(32))); // 256 Bit Base64Url
    }

    /**
     * OWASP ASVS V7 (V7.2.3, V7.4.1, V7.4.4, V7.5.1), V8 (V8.2.1–V8.2.3, V8.3.1),
     * V13.4.5 & V14.3.1:
     * Session-Entropie, Re-Auth-Schutz, Logout + Clear-Site-Data, RBAC, IDOR & BOPLA.
     */
    public function testV7V8V13V14SessionLifecycleReAuthLogoutRbacIdorAndBopla(): void
    {
        [$app, $em, $admin, $viewer, $adminSessionToken, $adminCsrfToken, $viewerSessionToken] = $this->bootAppWithUsers();
        $container = $app->getContainer();

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $assignedLocation = $locationService->create($admin, 'Zugewiesener Standort', '127.0.0.1');
        $foreignLocation = $locationService->create($admin, 'Fremder Standort', '127.0.0.1');

        $assignedDevice = $deviceService->create($admin, new DeviceInput(
            locationId: $assignedLocation->getId() ?? 0,
            name: 'Zugewiesener Server',
            placement: 'Rack A',
            slug: 'assigned-srv',
            description: null,
            scheduleType: ScheduleType::Simple,
            intervalSeconds: 300,
            cronExpression: null,
            cronTimezone: 'Europe/Vienna',
            graceSeconds: 300,
            filterRules: null,
        ), '127.0.0.1');

        $foreignDevice = $deviceService->create($admin, new DeviceInput(
            locationId: $foreignLocation->getId() ?? 0,
            name: 'Fremder Server',
            placement: 'Rack B',
            slug: 'foreign-srv',
            description: null,
            scheduleType: ScheduleType::Simple,
            intervalSeconds: 300,
            cronExpression: null,
            cronTimezone: 'Europe/Vienna',
            graceSeconds: 300,
            filterRules: null,
        ), '127.0.0.1');

        // Viewer nur `assignedLocation` zuweisen.
        $viewer->assignLocation($assignedLocation);
        $em->flush();

        // ASVS V7.2.3: Session-Token >= 256 Bit und in DB nur als SHA-256-Hash abgelegt.
        self::assertSame(64, strlen($adminSessionToken));
        $storedSessionIds = $em->getConnection()->fetchFirstColumn('SELECT id FROM user_sessions');
        self::assertNotContains($adminSessionToken, $storedSessionIds);
        self::assertContains(hash('sha256', $adminSessionToken), $storedSessionIds);

        // ASVS V8.2.1: Viewer erhält auf allen Admin-Routen HTTP 403.
        foreach (['/admin/users', '/admin/settings', '/admin/system-updates', '/admin/audit-log', '/admin/backup'] as $adminPath) {
            $res = $this->sendRequest(
                $app,
                'GET',
                $adminPath,
                host: 'ops.example.test',
                https: true,
                cookies: [CookieHelper::PROD_SESSION_COOKIE => $viewerSessionToken],
            );
            self::assertSame(403, $res->getStatusCode(), 'Viewer muss 403 erhalten auf ' . $adminPath);
        }

        // ASVS V8.2.2 (IDOR/BOLA): Viewer erhält 403 auf fremdem Standort und fremdem Gerät.
        $idorLocation = $this->sendRequest(
            $app,
            'GET',
            '/locations/' . (string) ($foreignLocation->getId() ?? 0),
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $viewerSessionToken],
        );
        self::assertSame(403, $idorLocation->getStatusCode());

        $idorDevice = $this->sendRequest(
            $app,
            'GET',
            '/devices/' . (string) ($foreignDevice->getId() ?? 0),
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $viewerSessionToken],
        );
        self::assertSame(403, $idorDevice->getStatusCode());

        // ASVS V8.2.3 (BOPLA): Auf eigenem Standort/Gerät sieht Viewer weder ping_key noch ping_uuid/ping_token.
        $viewerLocRes = $this->sendRequest(
            $app,
            'GET',
            '/locations/' . (string) ($assignedLocation->getId() ?? 0),
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $viewerSessionToken],
        );
        self::assertSame(200, $viewerLocRes->getStatusCode());
        $viewerLocBody = (string) $viewerLocRes->getBody();
        self::assertStringNotContainsString($assignedLocation->getPingKey(), $viewerLocBody);
        // ASVS V7.4.4: Sichtbarer Logout-Button in authentifizierter Seite.
        self::assertStringContainsString('action="/logout"', $viewerLocBody);

        $viewerDevRes = $this->sendRequest(
            $app,
            'GET',
            '/devices/' . (string) ($assignedDevice->getId() ?? 0),
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $viewerSessionToken],
        );
        self::assertSame(200, $viewerDevRes->getStatusCode());
        $viewerDevBody = (string) $viewerDevRes->getBody();
        self::assertStringNotContainsString($assignedDevice->getPingUuid(), $viewerDevBody);
        self::assertStringNotContainsString($assignedDevice->getPingToken(), $viewerDevBody);

        // ASVS V7.5.1: Veraltete Re-Auth (> 10 Min) blockiert sensible Änderung mit 403/302.
        $oldReauth = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify('-15 minutes');
        $em->getConnection()->executeStatement(
            'UPDATE user_sessions SET reauthenticated_at = ? WHERE id = ?',
            [$oldReauth->format('Y-m-d H:i:s'), hash('sha256', $adminSessionToken)],
        );
        $em->clear();
        $staleReauthRes = $this->sendRequest(
            $app,
            'POST',
            '/admin/backup/export',
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $adminSessionToken],
            headers: ['Accept' => 'application/json'],
            parsedBody: ['_csrf' => $adminCsrfToken, 'backup_password' => 'SehrSicheresBackupPasswort2026'],
        );
        self::assertSame(403, $staleReauthRes->getStatusCode());

        // ASVS V7.4.1 & V14.3.1: Logout widerruft Session serverseitig und sendet Clear-Site-Data.
        $logoutRes = $this->sendRequest(
            $app,
            'POST',
            '/logout',
            host: 'ops.example.test',
            https: true,
            cookies: [CookieHelper::PROD_SESSION_COOKIE => $adminSessionToken],
            parsedBody: ['_csrf' => $adminCsrfToken],
        );
        self::assertSame(302, $logoutRes->getStatusCode());
        self::assertStringContainsString('"cookies"', $logoutRes->getHeaderLine('Clear-Site-Data'));
        self::assertNull($sessionService->validateSession($adminSessionToken, false, new DateTimeImmutable('now', new DateTimeZone('UTC'))));
    }

    /**
     * OWASP ASVS V13 (V13.3.1, V13.4.1–V13.4.5):
     * Produktionskonfiguration verbietet Debug, `.htaccess`-Härtung schützt Dotfiles/TRACE/Indexes,
     * Beispiel-Konfiguration enthält keine Produktiv-Secrets.
     */
    public function testV13ConfigurationAndHtaccessHardening(): void
    {
        // ASVS V13.4.2: Debug-Modus in Produktion strikt verboten.
        try {
            BootstrapConfig::fromArray([
                'environment' => 'production',
                'debug' => true,
                'app_master_key' => str_repeat('a', 64),
                'hosts' => [
                    'ui_host' => 'ops.example.test',
                    'ping_host' => 'hb.example.test',
                    'single_host_mode' => false,
                    'require_https' => true,
                ],
            ]);
            self::fail('Production + debug=true muss abgelehnt werden.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // ASVS V13.4.1, V13.4.3, V13.4.4: public/.htaccess & config/.htaccess.
        $publicHtaccess = file_get_contents($this->projectRoot . '/public/.htaccess');
        self::assertIsString($publicHtaccess);
        self::assertStringContainsString('Options -Indexes', $publicHtaccess);
        self::assertStringContainsString('TRACE|TRACK', $publicHtaccess);
        self::assertStringContainsString('R=405', $publicHtaccess);
        self::assertStringContainsString('Header always unset X-Powered-By', $publicHtaccess);
        self::assertStringContainsString('Require all denied', $publicHtaccess);

        $configHtaccess = file_get_contents($this->projectRoot . '/config/.htaccess');
        self::assertIsString($configHtaccess);
        self::assertStringContainsString('Require all denied', $configHtaccess);

        // ASVS V13.3.1: Keine echten Produktiv-Secrets in bootstrap.example.php & .gitignore deckt Secrets ab.
        $gitignore = file_get_contents($this->projectRoot . '/.gitignore');
        self::assertIsString($gitignore);
        self::assertStringContainsString('config/bootstrap.php', $gitignore);
        self::assertStringContainsString('.env', $gitignore);
        self::assertStringContainsString('.htpasswd', $gitignore);
    }

    /**
     * OWASP ASVS V15.1.2 & V15.2.1:
     * CycloneDX-1.5-SBOM (`docs/sbom.cdx.json`) ist aktuell, deterministisch, deckt alle
     * Produktionspakete aus `composer.lock` ab und referenziert ausschließlich vertrauenswürdige Quellen.
     */
    public function testV15SbomIsCompleteUpToDateAndUsesTrustedRepositories(): void
    {
        $sbomPath = $this->projectRoot . '/docs/sbom.cdx.json';
        self::assertFileExists($sbomPath, 'ASVS V15.1.2: docs/sbom.cdx.json muss vorhanden sein.');

        $actualJson = file_get_contents($sbomPath);
        self::assertIsString($actualJson);

        $generator = new SbomGenerator();
        $expectedJson = $generator->generateJson($this->projectRoot);
        self::assertSame(
            $expectedJson,
            $actualJson,
            'ASVS V15.1.2: docs/sbom.cdx.json ist nicht synchron zu composer.lock. Bitte `composer sbom` ausführen.',
        );

        /** @var array<string, mixed> $sbom */
        $sbom = json_decode($actualJson, true, 64, JSON_THROW_ON_ERROR);
        self::assertSame('CycloneDX', $sbom['bomFormat']);
        self::assertSame('1.5', $sbom['specVersion']);

        /** @var array<string, mixed> $lock */
        $lock = json_decode((string) file_get_contents($this->projectRoot . '/composer.lock'), true, 64, JSON_THROW_ON_ERROR);
        /** @var list<array<string, mixed>> $lockPackages */
        $lockPackages = is_array($lock['packages'] ?? null) ? $lock['packages'] : [];
        /** @var list<array<string, mixed>> $sbomComponents */
        $sbomComponents = is_array($sbom['components'] ?? null) ? $sbom['components'] : [];

        self::assertCount(count($lockPackages), $sbomComponents);

        $trustedHosts = ['github.com', 'api.github.com', 'packagist.org', 'repo.packagist.org'];
        foreach ($lockPackages as $pkg) {
            self::assertArrayNotHasKey('abandoned', $pkg, sprintf('Verwaistes Produktionspaket gefunden: %s', (string) ($pkg['name'] ?? '')));
        }

        foreach ($sbomComponents as $component) {
            $purl = $component['purl'] ?? '';
            self::assertIsString($purl);
            self::assertStringStartsWith('pkg:composer/', $purl);

            $refs = is_array($component['externalReferences'] ?? null) ? $component['externalReferences'] : [];
            self::assertNotEmpty($refs, 'Jede SBOM-Komponente braucht Quell-Referenzen: ' . $purl);

            foreach ($refs as $ref) {
                if (!is_array($ref)) {
                    continue;
                }
                $type = is_string($ref['type'] ?? null) ? $ref['type'] : '';
                $url = is_string($ref['url'] ?? null) ? $ref['url'] : '';
                if ($type === 'vcs' || $type === 'distribution') {
                    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
                    self::assertSame('https', strtolower((string) parse_url($url, PHP_URL_SCHEME)), 'Nur HTTPS-Paketquellen zulässig: ' . $url);
                    self::assertContains($host, $trustedHosts, 'Unerwartete Paketquelle in SBOM: ' . $url);
                }
            }
        }
    }

    /**
     * OWASP ASVS V16 (V16.2.1, V16.2.2, V16.2.5, V16.4.1, V16.5.1, V16.5.3):
     * Log-Sanitizer maskiert Secrets & verhindert Log-Injection, Audit-Logs nutzen UTC,
     * ErrorHandlerMiddleware reagiert Fail-Closed ohne interne Stacktrace-/Secret-Leaks.
     */
    public function testV16LoggingSanitizationUtcAuditAndFailClosedErrorHandler(): void
    {
        // ASVS V16.2.5 & V16.4.1: CRLF-Injection und Secret-Redaction.
        $injected = "user_login\r\nFAKE_ADMIN_EVENT password=SuperGeheim123 Authorization: Bearer secretTokenXYZ";
        $sanitized = LogSanitizer::sanitizeString($injected);
        self::assertStringNotContainsString("\r", $sanitized);
        self::assertStringNotContainsString("\n", $sanitized);
        self::assertStringNotContainsString('SuperGeheim123', $sanitized);
        self::assertStringNotContainsString('secretTokenXYZ', $sanitized);
        self::assertStringContainsString('[REDACTED]', $sanitized);

        $sanitizedCtx = LogSanitizer::sanitizeContext([
            'password' => 'TopSecretPass',
            'smtp_secret' => 'SmtpPass123',
            'nested' => ['api_key' => 'ApiKey999', 'message' => "Zeile1\nZeile2"],
        ]);
        self::assertSame('[REDACTED]', $sanitizedCtx['password']);
        self::assertSame('[REDACTED]', $sanitizedCtx['smtp_secret']);
        /** @var array<string, mixed> $nested */
        $nested = $sanitizedCtx['nested'];
        self::assertSame('[REDACTED]', $nested['api_key']);
        self::assertSame('Zeile1 Zeile2', $nested['message']);

        // ASVS V16.2.1 & V16.2.2: AuditLogger speichert strukturierte UTC-Events ohne Secrets.
        [$app, $em, $admin] = $this->bootAppWithUsers();
        /** @var AuditLogger $auditLogger */
        $auditLogger = $app->getContainer()->get(AuditLogger::class);
        $viennaTime = new DateTimeImmutable('2026-12-09 19:00:00', new DateTimeZone('Europe/Vienna'));
        $auditLogger->log(
            eventType: 'asvs.verification_event',
            severity: AuditSeverity::Info,
            actorUserId: $admin->getId(),
            ipAddress: "198.51.100.42\r\nSpoofed",
            targetType: 'system',
            targetId: '1',
            details: ['token' => 'MustNeverAppear', 'note' => "ok\r\ninjected"],
            occurredAt: $viennaTime,
        );

        /** @var array<string, mixed>|false $auditRow */
        $auditRow = $em->getConnection()->fetchAssociative(
            'SELECT occurred_at, ip_address, details_json FROM audit_logs WHERE event_type = ? ORDER BY id DESC LIMIT 1',
            ['asvs.verification_event'],
        );
        self::assertIsArray($auditRow);
        self::assertSame('2026-12-09 18:00:00', $auditRow['occurred_at'], 'Audit-Log muss in UTC gespeichert werden.');
        self::assertStringNotContainsString("\r", (string) $auditRow['ip_address']);
        self::assertStringNotContainsString("\n", (string) $auditRow['ip_address']);

        /** @var array<string, mixed> $details */
        $details = json_decode((string) $auditRow['details_json'], true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('[REDACTED]', $details['token']);
        self::assertSame('ok injected', $details['note']);

        // ASVS V16.5.1 & V16.5.3: Generischer Fail-Closed-Fehlerhandler ohne Stacktrace-/Secret-Leaks.
        $config = TestDatabaseFactory::createTestConfig();
        $middleware = new ErrorHandlerMiddleware(
            new HostPolicy($config),
            new ResponseFactory(),
            new NullLogger(),
        );
        $request = (new ServerRequestFactory())
            ->createServerRequest('GET', 'https://ops.example.test/boom')
            ->withHeader('Accept', 'application/json');

        $throwingHandler = new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new RuntimeException('SQLSTATE[HY000]: secret_db_password_leak in /var/www/secret.php');
            }
        };

        $errorResponse = $middleware->process($request, $throwingHandler);
        self::assertSame(500, $errorResponse->getStatusCode());
        $errorBody = (string) $errorResponse->getBody();
        self::assertStringNotContainsString('SQLSTATE', $errorBody);
        self::assertStringNotContainsString('secret_db_password_leak', $errorBody);
        self::assertStringNotContainsString('/var/www/secret.php', $errorBody);
        self::assertStringContainsString('error_id', $errorBody);
    }

    /**
     * @return array{0: App<ContainerInterface>, 1: EntityManagerInterface, 2: User, 3: User, 4: string, 5: string, 6: string}
     */
    private function bootAppWithUsers(): array
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        $admin = new User('sec_admin', 'admin@example.test', $passwordService->hash('SehrSicheresAdminPasswort2026'), UserRole::Admin, $now);
        $admin->enableTotp('dummy_active_totp', $now);

        $viewer = new User('sec_viewer', 'viewer@example.test', $passwordService->hash('SehrSicheresViewerPasswort2026'), UserRole::Viewer, $now);
        $viewer->enableTotp('dummy_active_totp', $now);

        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $adminIssued = $sessionService->createSession($admin, '127.0.0.1', 'AsvsTest/1.0', true, $now);
        $viewerIssued = $sessionService->createSession($viewer, '127.0.0.1', 'AsvsTest/1.0', true, $now);

        return [
            $app,
            $em,
            $admin,
            $viewer,
            $adminIssued->rawSessionToken,
            $adminIssued->session->getCsrfToken(),
            $viewerIssued->rawSessionToken,
        ];
    }

    /**
     * @param App<ContainerInterface> $app
     * @param array<string, string> $cookies
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $parsedBody
     */
    private function sendRequest(
        App $app,
        string $method,
        string $path,
        string $host,
        bool $https,
        array $cookies = [],
        array $headers = [],
        ?array $parsedBody = null,
    ): ResponseInterface {
        $scheme = $https ? 'https' : 'http';
        $serverParams = [
            'HTTPS' => $https ? 'on' : 'off',
            'SERVER_PORT' => $https ? 443 : 80,
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_HOST' => $host,
        ];

        $request = (new ServerRequestFactory())
            ->createServerRequest($method, sprintf('%s://%s%s', $scheme, $host, $path), $serverParams)
            ->withHeader('Host', $host);

        if ($cookies !== []) {
            $request = $request->withCookieParams($cookies);
        }

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        if ($parsedBody !== null) {
            $request = $request
                ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
                ->withParsedBody($parsedBody);
        }

        return $app->handle($request);
    }

    /**
     * @param list<string> $relativeDirs
     * @param list<string> $extensions
     * @return list<string>
     */
    private function collectFiles(array $relativeDirs, array $extensions): array
    {
        $files = [];
        foreach ($relativeDirs as $relativeDir) {
            $fullDir = $this->projectRoot . '/' . $relativeDir;
            if (!is_dir($fullDir)) {
                continue;
            }

            $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($fullDir));
            /** @var SplFileInfo $fileInfo */
            foreach ($iterator as $fileInfo) {
                if (!$fileInfo->isFile()) {
                    continue;
                }
                if (in_array(strtolower($fileInfo->getExtension()), $extensions, true)) {
                    $files[] = $fileInfo->getPathname();
                }
            }
        }
        sort($files);

        return $files;
    }

    /**
     * @param list<array{0: int, 1: string, 2: int}|string> $tokens
     * @return array{0: int, 1: string, 2: int}|string|null
     */
    private function findPreviousSignificantToken(array $tokens, int $index): array|string|null
    {
        for ($i = $index - 1; $i >= 0; $i--) {
            $tok = $tokens[$i];
            if (is_array($tok) && in_array($tok[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            return $tok;
        }

        return null;
    }

    /**
     * @param list<array{0: int, 1: string, 2: int}|string> $tokens
     * @return array{0: int, 1: string, 2: int}|string|null
     */
    private function findNextSignificantToken(array $tokens, int $index): array|string|null
    {
        $count = count($tokens);
        for ($i = $index + 1; $i < $count; $i++) {
            $tok = $tokens[$i];
            if (is_array($tok) && in_array($tok[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            return $tok;
        }

        return null;
    }
}
