<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use App\Infrastructure\Http\CurlHttpTransport;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\HttpTransportRequest;
use App\Infrastructure\Http\IpAddressValidator;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpException;
use App\Infrastructure\Http\ValidatedTarget;
use App\Tests\Support\RecordingHttpTransport;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische SSRF-, TLS-, DNS-Pinning- und Redirect-Tests für `SafeHttpClient` (T1.5).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.3.6, V12.3.1, V12.3.2, V13.2.4 und V15.3.2.
 */
final class SafeHttpClientTest extends TestCase
{
    /**
     * @return iterable<string, array{0: string}>
     */
    public static function blockedSchemeAndMalformedUrlProvider(): iterable
    {
        yield 'plain http' => ['http://api.pushover.net/1/messages.json'];
        yield 'ftp scheme' => ['ftp://example.com/file'];
        yield 'file scheme' => ['file:///etc/passwd'];
        yield 'gopher scheme' => ['gopher://127.0.0.1:6379/_INFO'];
        yield 'data scheme' => ['data:text/plain;base64,SGVsbG8='];
        yield 'userinfo confusion' => ['https://api.pushover.net@127.0.0.1/'];
        yield 'userinfo with password' => ['https://user:pass@example.com/hook'];
        yield 'crlf injection in url' => ["https://example.com/hook\r\nX-Injected: 1"];
        yield 'blocked port 80' => ['https://example.com:80/hook'];
        yield 'blocked port 22' => ['https://example.com:22/'];
        yield 'blocked port 3306' => ['https://example.com:3306/'];
        yield 'blocked localhost' => ['https://localhost/admin'];
        yield 'blocked dot local' => ['https://nas.local/api'];
        yield 'blocked dot internal' => ['https://metadata.internal/latest'];
        yield 'obfuscated decimal ip' => ['https://2130706433/'];
        yield 'obfuscated hex ip' => ['https://0x7f000001/'];
        yield 'obfuscated octal ip' => ['https://0177.0.0.1/'];
        yield 'short ipv4' => ['https://127.1/'];
    }

    #[DataProvider('blockedSchemeAndMalformedUrlProvider')]
    public function testRejectsDisallowedSchemesPortsHostnamesAndObfuscatedUrls(string $url): void
    {
        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient(
            $this->createMockDns(['example.com' => ['93.184.216.34']]),
            $transport,
        );

        try {
            $client->get($url);
            self::fail('Unsichere URL hätte abgelehnt werden müssen: ' . $url);
        } catch (SafeHttpException) {
            self::assertSame(0, $transport->getCallCount());
        }
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function privateAndReservedIpsProvider(): iterable
    {
        yield 'ipv4 loopback' => ['127.0.0.1'];
        yield 'ipv4 loopback high' => ['127.255.255.254'];
        yield 'ipv4 rfc1918 10/8' => ['10.0.0.1'];
        yield 'ipv4 rfc1918 172.16/12' => ['172.16.0.1'];
        yield 'ipv4 rfc1918 172.31/12' => ['172.31.255.254'];
        yield 'ipv4 rfc1918 192.168/16' => ['192.168.1.1'];
        yield 'ipv4 cloud metadata' => ['169.254.169.254'];
        yield 'ipv4 cgnat' => ['100.64.0.1'];
        yield 'ipv4 unspecified' => ['0.0.0.0'];
        yield 'ipv4 multicast' => ['224.0.0.1'];
        yield 'ipv4 broadcast' => ['255.255.255.255'];
        yield 'ipv6 loopback' => ['::1'];
        yield 'ipv6 unspecified' => ['::'];
        yield 'ipv6 link-local' => ['fe80::1'];
        yield 'ipv6 unique local fc' => ['fc00::1'];
        yield 'ipv6 unique local fd' => ['fd12:3456:789a::1'];
        yield 'ipv4-mapped ipv6 loopback' => ['::ffff:127.0.0.1'];
        yield 'ipv4-mapped ipv6 metadata' => ['::ffff:169.254.169.254'];
        yield 'ipv6 nat64 private' => ['64:ff9b::10.0.0.1'];
        yield 'ipv6 multicast' => ['ff02::1'];
    }

    #[DataProvider('privateAndReservedIpsProvider')]
    public function testRejectsPrivateAndReservedIpsBothAsLiteralAndViaDns(string $ip): void
    {
        self::assertFalse(IpAddressValidator::isPublicRoutableIp($ip));

        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient(
            $this->createMockDns(['rebind.attacker.example' => [$ip]]),
            $transport,
        );

        // 1. Als DNS-Antwort abgelehnt
        try {
            $client->get('https://rebind.attacker.example/hook');
            self::fail('Private/reservierte DNS-IP hätte abgelehnt werden müssen: ' . $ip);
        } catch (SafeHttpException) {
            self::assertSame(0, $transport->getCallCount());
        }

        // 2. Als direktes IP-Literal abgelehnt
        $literalTransport = new RecordingHttpTransport();
        $literalClient = new SafeHttpClient($this->createMockDns([]), $literalTransport);
        $literalHost = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        try {
            $literalClient->get('https://' . $literalHost . '/hook');
            self::fail('Privates/reserviertes IP-Literal hätte abgelehnt werden müssen: ' . $ip);
        } catch (SafeHttpException) {
            self::assertSame(0, $literalTransport->getCallCount());
        }
    }

    public function testRejectsMixedDnsResolutionContainingAnyPrivateIp(): void
    {
        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient(
            $this->createMockDns([
                'dual.attacker.example' => ['93.184.216.34', '127.0.0.1'],
            ]),
            $transport,
        );

        $this->expectException(SafeHttpException::class);
        try {
            $client->get('https://dual.attacker.example/notify');
        } finally {
            self::assertSame(0, $transport->getCallCount());
        }
    }

    public function testRejectsUnresolvableHostname(): void
    {
        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient($this->createMockDns([]), $transport);

        $this->expectException(SafeHttpException::class);
        $client->get('https://nonexistent.example.invalid/hook');
    }

    public function testEnforcesHostAllowlistAndOptionalAllowedPorts(): void
    {
        $transport = $this->createRecordingTransport();
        $dns = $this->createMockDns([
            'api.pushover.net' => ['93.184.216.34'],
            'ntfy.selfhosted.example' => ['1.1.1.1'],
        ]);

        $client = new SafeHttpClient($dns, $transport, allowedPorts: [443, 8443]);

        // Erlaubter Host in Allowlist funktioniert
        $res = $client->postForm(
            'https://api.pushover.net/1/messages.json',
            ['token' => 'app', 'user' => 'usr', 'message' => 'Alarm'],
            allowedHosts: ['api.pushover.net'],
        );
        self::assertTrue($res->isSuccessful());
        self::assertSame(1, $transport->getCallCount());
        $lastReq = $transport->getLastRequest();
        self::assertNotNull($lastReq);
        self::assertSame('93.184.216.34', $lastReq->target->pinnedIp);
        self::assertSame('application/x-www-form-urlencoded; charset=UTF-8', $lastReq->headers['Content-Type']);

        // Erlaubter benutzerdefinierter Port 8443 funktioniert
        $resPort = $client->postJson('https://ntfy.selfhosted.example:8443/alerts', ['title' => 'DOWN']);
        self::assertTrue($resPort->isSuccessful());
        $lastPortReq = $transport->getLastRequest();
        self::assertNotNull($lastPortReq);
        self::assertSame(8443, $lastPortReq->target->port);
        self::assertSame('{"title":"DOWN"}', $lastPortReq->body);

        // Nicht in Allowlist enthaltener Host wird geblockt (ASVS V13.2.4)
        $this->expectException(SafeHttpException::class);
        $client->get('https://ntfy.selfhosted.example/alerts', allowedHosts: ['api.pushover.net']);
    }

    /**
     * @return iterable<string, array{0: int}>
     */
    public static function redirectStatusCodesProvider(): iterable
    {
        yield '301 Moved Permanently' => [301];
        yield '302 Found' => [302];
        yield '303 See Other' => [303];
        yield '307 Temporary Redirect' => [307];
        yield '308 Permanent Redirect' => [308];
    }

    #[DataProvider('redirectStatusCodesProvider')]
    public function testRejectsHttpRedirects(int $statusCode): void
    {
        $transport = $this->createRecordingTransport(
            new HttpResponse($statusCode, '', ['location' => 'https://127.0.0.1/secret']),
        );
        $client = new SafeHttpClient(
            $this->createMockDns(['hooks.slack.com' => ['93.184.216.34']]),
            $transport,
        );

        $this->expectException(SafeHttpException::class);
        $client->get('https://hooks.slack.com/services/T00/B00/XXX');
    }

    public function testRejectsCrlfInjectionInOutgoingHeaders(): void
    {
        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient(
            $this->createMockDns(['discord.com' => ['93.184.216.34']]),
            $transport,
        );

        $this->expectException(SafeHttpException::class);
        $client->get('https://discord.com/api/webhooks/1/tok', [
            'X-Custom' => "valid\r\nAuthorization: Bearer evil",
        ]);
    }

    public function testLogsBlockedAttemptWithoutExposingSecretUrlPathOrQuery(): void
    {
        $testHandler = new TestHandler();
        $logger = new Logger('http-test', [$testHandler]);
        $transport = $this->createRecordingTransport();
        $client = new SafeHttpClient(
            $this->createMockDns(['hc-ping.com' => ['127.0.0.1']]),
            $transport,
            $logger,
        );

        try {
            $client->get('https://hc-ping.com/super-secret-watchdog-uuid?token=topsecret');
            self::fail('Erwartete SafeHttpException wurde nicht ausgelöst.');
        } catch (SafeHttpException) {
            // Erwartet
        }

        $records = $testHandler->getRecords();
        self::assertCount(1, $records);
        self::assertSame('https://hc-ping.com', $records[0]->context['target']);
        $serialized = (string) json_encode($records[0]->context, JSON_UNESCAPED_SLASHES);
        self::assertStringNotContainsString('super-secret-watchdog-uuid', $serialized);
        self::assertStringNotContainsString('topsecret', $serialized);
    }

    public function testCurlTransportBuildsHardenedTlsNoRedirectAndDnsPinnedOptions(): void
    {
        $transport = new CurlHttpTransport();

        // IPv4 DNS-Pinning
        $reqV4 = new HttpTransportRequest(
            method: 'POST',
            target: new ValidatedTarget(
                url: 'https://api.telegram.org/bot123/sendMessage',
                host: 'api.telegram.org',
                port: 443,
                pinnedIp: '149.154.167.220',
                resolvedIps: ['149.154.167.220'],
            ),
            headers: ['Content-Type' => 'application/json; charset=UTF-8'],
            body: '{"text":"OK"}',
            connectTimeoutSeconds: 3,
            timeoutSeconds: 5,
            maxResponseBytes: 1_048_576,
        );

        $optsV4 = $transport->buildCurlOptions($reqV4);
        self::assertFalse($optsV4[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $optsV4[CURLOPT_MAXREDIRS]);
        self::assertTrue($optsV4[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $optsV4[CURLOPT_SSL_VERIFYHOST]);
        self::assertSame(CURL_SSLVERSION_TLSv1_2, $optsV4[CURLOPT_SSLVERSION]);
        self::assertSame(3, $optsV4[CURLOPT_CONNECTTIMEOUT]);
        self::assertSame(5, $optsV4[CURLOPT_TIMEOUT]);
        self::assertSame(['api.telegram.org:443:149.154.167.220'], $optsV4[CURLOPT_RESOLVE]);

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            self::assertSame('https', $optsV4[CURLOPT_PROTOCOLS_STR]);
        } else {
            self::assertSame(CURLPROTO_HTTPS, $optsV4[CURLOPT_PROTOCOLS]);
        }

        // IPv6 DNS-Pinning mit Klammern
        $reqV6 = new HttpTransportRequest(
            method: 'GET',
            target: new ValidatedTarget(
                url: 'https://ipv6.example.com/status',
                host: 'ipv6.example.com',
                port: 443,
                pinnedIp: '2606:2800:220:1:248:1893:25c8:1946',
                resolvedIps: ['2606:2800:220:1:248:1893:25c8:1946'],
            ),
            headers: [],
            body: null,
            connectTimeoutSeconds: 3,
            timeoutSeconds: 5,
            maxResponseBytes: 1_048_576,
        );

        $optsV6 = $transport->buildCurlOptions($reqV6);
        self::assertSame(
            ['ipv6.example.com:443:[2606:2800:220:1:248:1893:25c8:1946]'],
            $optsV6[CURLOPT_RESOLVE],
        );
    }

    /**
     * @param array<string, list<string>> $records
     */
    private function createMockDns(array $records): DnsResolverInterface
    {
        return new class ($records) implements DnsResolverInterface {
            /**
             * @param array<string, list<string>> $records
             */
            public function __construct(private array $records)
            {
            }

            public function resolve(string $host): array
            {
                return $this->records[strtolower($host)] ?? [];
            }
        };
    }

    private function createRecordingTransport(?HttpResponse $cannedResponse = null): RecordingHttpTransport
    {
        return $cannedResponse !== null
            ? new RecordingHttpTransport($cannedResponse)
            : new RecordingHttpTransport();
    }
}
