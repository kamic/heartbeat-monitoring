<?php

declare(strict_types=1);

namespace App\Tests\Unit\Notification;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Adapter\Notification\NotificationDeliveryException;
use App\Adapter\Notification\NotificationMessage;
use App\Adapter\Notification\NtfyNotificationAdapter;
use App\Adapter\Notification\PushoverNotificationAdapter;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Mail\SymfonySmtpMailerFactory;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\RecordingHttpTransport;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
use Symfony\Component\Mailer\Transport\Smtp\Stream\SocketStream;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

/**
 * Deterministische Tests für T5.2: Benachrichtigungs-Adapter Teil 1
 * (`EmailNotificationAdapter`, `PushoverNotificationAdapter`, `NtfyNotificationAdapter`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.3.6, V1.3.11, V12.3.1 und V12.3.2:
 * - Symfony Mailer TLS >= 1.2 + `requireTls=true` + Zertifikatsprüfung + CRLF-/Header-Injection-Schutz
 * - Pushover-Form-Payloads, Prioritäten inkl. Emergency-Retry/Expire, Host-Allowlist & Fehlerbehandlung
 * - ntfy Cloud & Self-Hosted über `SafeHttpClient`, UTF-8-JSON, Auth-Header & SSRF-Blockade privater IPs
 */
final class NotificationAdaptersPart1Test extends TestCase
{
    public function testSmtpConfigTlsHardeningAndEmailAdapterHeaderSanitizing(): void
    {
        // 1. SmtpConfig lehnt Klartext & CRLF-/NUL-Injection ab (ASVS V1.3.11, V12.3.1)
        foreach (['none', 'plain', ''] as $badEnc) {
            try {
                new SmtpConfig('smtp.example.test', 587, $badEnc, 'u', 'p', 'noreply@example.test');
                self::fail('Klartext-SMTP hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        foreach ([
            ["smtp.example.test\r\n", 'noreply@example.test', 'Monitor'],
            ['smtp.example.test', "noreply@example.test\r\nBcc: evil@attacker.test", 'Monitor'],
            ['smtp.example.test', 'noreply@example.test', "Monitor\nX-Injected: 1"],
        ] as [$host, $from, $name]) {
            try {
                new SmtpConfig($host, 587, 'tls', 'user', 'pass', $from, $name);
                self::fail('SMTP-Header-Injection hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // 2. SymfonySmtpMailerFactory erzwingt TLS >= 1.2, requireTls=true & Zertifikatsprüfung (V12.3.1/V12.3.2)
        $smtpFactory = new SymfonySmtpMailerFactory();
        $cfg = new SmtpConfig('smtp.world4you.test', 587, 'tls', 'hb@example.test', 'SuperSecretSmtpPw!', 'hb@example.test', 'Heartbeat');
        $transport = $smtpFactory->createTransport($cfg);
        self::assertInstanceOf(EsmtpTransport::class, $transport);
        self::assertTrue($transport->isTlsRequired());
        self::assertTrue($transport->isAutoTls());

        $stream = $transport->getStream();
        self::assertInstanceOf(SocketStream::class, $stream);
        $sslOpts = $stream->getStreamOptions()['ssl'] ?? [];
        self::assertIsArray($sslOpts);
        self::assertTrue($sslOpts['verify_peer']);
        self::assertTrue($sslOpts['verify_peer_name']);
        self::assertFalse($sslOpts['allow_self_signed']);
        self::assertSame('smtp.world4you.test', $sslOpts['peer_name']);
        self::assertSame(STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT, $sslOpts['crypto_method']);

        // 3. EmailNotificationAdapter über Mock-Transport + SettingsService
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();
        $settings->setMany([
            SettingsService::KEY_SMTP_HOST => 'smtp.world4you.test',
            SettingsService::KEY_SMTP_PORT => '587',
            SettingsService::KEY_SMTP_ENCRYPTION => 'tls',
            SettingsService::KEY_SMTP_USERNAME => 'hb@example.test',
            SettingsService::KEY_SMTP_PASSWORD => 'SuperSecretSmtpPw!',
            SettingsService::KEY_SMTP_FROM_EMAIL => 'hb@example.test',
            SettingsService::KEY_SMTP_FROM_NAME => 'Heartbeat Monitoring',
        ]);

        // Container hat alle 3 T5.2-Adapter bereits in NotificationChannelRegistry registriert
        /** @var NotificationChannelRegistry $registry */
        $registry = $container->get(NotificationChannelRegistry::class);
        self::assertTrue($registry->has(NotificationChannelType::Email));
        self::assertTrue($registry->has(NotificationChannelType::Pushover));
        self::assertTrue($registry->has(NotificationChannelType::Ntfy));

        /** @var \ArrayObject<int, RawMessage> $sentMessages */
        $sentMessages = new \ArrayObject();
        $recordingTransport = new class ($sentMessages) implements TransportInterface {
            /**
             * @param \ArrayObject<int, RawMessage> $sentMessages
             */
            public function __construct(private readonly \ArrayObject $sentMessages)
            {
            }

            public function send(RawMessage $message, ?Envelope $envelope = null): ?SentMessage
            {
                $this->sentMessages->append($message);

                return null;
            }

            public function __toString(): string
            {
                return 'mock://smtp';
            }
        };

        $mockFactory = new class ($recordingTransport) implements SmtpMailerFactoryInterface {
            public function __construct(private readonly TransportInterface $transport)
            {
            }

            public function createTransport(SmtpConfig $config): TransportInterface
            {
                return $this->transport;
            }
        };

        $emailAdapter = new EmailNotificationAdapter($settings, $mockFactory);

        // Header-Injection im Empfänger wird strikt abgelehnt
        try {
            $emailAdapter->validateConfig(['to' => "victim@example.test\r\nBcc: attacker@evil.test"]);
            self::fail('CRLF im Empfänger hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            // Erwartet
        }

        // Zeilenumbrüche im Titel werden sauber neutralisiert (ASVS V1.3.11)
        $msg = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: "[DOWN] Wien / Gerät\r\nBcc: attacker@evil.test",
            body: "Gerät überfällig.\nLetzter Ping vor 15 Min.",
            deviceUrl: 'https://ops.example.test/devices/1',
            occurredAt: new DateTimeImmutable('2026-12-08 15:00:00', new DateTimeZone('UTC')),
        );
        $emailAdapter->send(['to' => 'Admin@Example.Test', 'subject_prefix' => '[Monitor]'], $msg);

        self::assertCount(1, $sentMessages);
        $sent = $sentMessages[0];
        self::assertInstanceOf(Email::class, $sent);
        self::assertSame('admin@example.test', $sent->getTo()[0]->getAddress());
        $subject = (string) $sent->getSubject();
        self::assertStringNotContainsString("\r", $subject);
        self::assertStringNotContainsString("\n", $subject);
        self::assertStringStartsWith('[Monitor] [DOWN] Wien / Gerät', $subject);
        self::assertStringContainsString('Details: https://ops.example.test/devices/1', (string) $sent->getTextBody());
        $htmlBody = (string) $sent->getHtmlBody();
        self::assertStringContainsString('cid:brand-mark', $htmlBody);
        self::assertStringContainsString('https://ops.example.test/devices/1', $htmlBody);
        self::assertNotEmpty($sent->getAttachments());

        // Fehler im SMTP-Transport wirft NotificationDeliveryException OHNE Passwort-Leak
        $failingFactory = new class () implements SmtpMailerFactoryInterface {
            public function createTransport(SmtpConfig $config): TransportInterface
            {
                throw new RuntimeException('AUTH failed for SuperSecretSmtpPw!');
            }
        };
        $failingEmailAdapter = new EmailNotificationAdapter($settings, $failingFactory);
        try {
            $failingEmailAdapter->send(['to' => 'admin@example.test'], $msg);
            self::fail('Fehlerhafter Transport hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringNotContainsString('SuperSecretSmtpPw!', $e->getMessage());
        }
    }

    public function testPushoverAdapterPayloadPrioritiesAndErrorHandling(): void
    {
        $transport = new RecordingHttpTransport(new HttpResponse(200, '{"status":1,"request":"abc"}'));
        $client = $this->createSafeHttpClient($transport, ['api.pushover.net' => ['93.184.216.34']]);
        $adapter = new PushoverNotificationAdapter($client);

        $validToken = str_repeat('a', 30);
        $validUser = str_repeat('u', 30);

        // 1. DOWN-Event setzt automatisch Priorität 1 + sendet Form-Payload an api.pushover.net
        $downMsg = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: '[DOWN] Wien / NAS',
            body: 'Backup-Ping überfällig',
            deviceUrl: 'https://ops.example.test/devices/5',
            occurredAt: new DateTimeImmutable('2026-12-08 16:00:00', new DateTimeZone('UTC')),
        );
        $adapter->send([
            'api_token' => $validToken,
            'user_key' => $validUser,
            'device' => 'iphone16',
            'sound' => 'siren',
        ], $downMsg);

        $req = $transport->getLastRequest();
        self::assertNotNull($req);
        self::assertSame('POST', $req->method);
        self::assertSame(PushoverNotificationAdapter::ENDPOINT_URL, $req->target->url);
        self::assertSame('93.184.216.34', $req->target->pinnedIp);

        /** @var array<string, string> $parsedForm */
        $parsedForm = [];
        parse_str((string) $req->body, $parsedForm);
        self::assertSame($validToken, $parsedForm['token']);
        self::assertSame($validUser, $parsedForm['user']);
        self::assertSame('1', $parsedForm['priority']);
        self::assertSame('iphone16', $parsedForm['device']);
        self::assertSame('siren', $parsedForm['sound']);
        self::assertSame('https://ops.example.test/devices/5', $parsedForm['url']);

        // 2. Emergency-Priorität 2 ergänzt verpflichtende Felder `retry=60` und `expire=3600`
        $adapter->send([
            'api_token' => $validToken,
            'user_key' => $validUser,
            'priority' => 2,
        ], $downMsg);
        $emergencyReq = $transport->getLastRequest();
        self::assertNotNull($emergencyReq);
        /** @var array<string, string> $emergencyForm */
        $emergencyForm = [];
        parse_str((string) $emergencyReq->body, $emergencyForm);
        self::assertSame('2', $emergencyForm['priority']);
        self::assertSame('60', $emergencyForm['retry']);
        self::assertSame('3600', $emergencyForm['expire']);

        // 3. Ungültige Config abgelehnt
        try {
            $adapter->validateConfig(['api_token' => 'short', 'user_key' => $validUser]);
            self::fail('Zu kurzer Pushover-Token hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            // Erwartet
        }

        // 4. API-Fehler (HTTP 400 / status:0) wirft NotificationDeliveryException ohne Secret-Leak
        $errTransport = new RecordingHttpTransport(new HttpResponse(400, '{"status":0,"errors":["invalid token"]}'));
        $errAdapter = new PushoverNotificationAdapter($this->createSafeHttpClient($errTransport, ['api.pushover.net' => ['93.184.216.34']]));
        try {
            $errAdapter->send(['api_token' => $validToken, 'user_key' => $validUser], $downMsg);
            self::fail('HTTP 400 hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringContainsString('HTTP 400', $e->getMessage());
            self::assertStringNotContainsString($validToken, $e->getMessage());
            self::assertStringNotContainsString($validUser, $e->getMessage());
        }
    }

    public function testNtfyCloudSelfHostedAuthAndSsrfProtection(): void
    {
        $dnsMap = [
            'ntfy.sh' => ['93.184.216.35'],
            'ntfy.example.at' => ['93.184.216.36'],
            'internal.evil.test' => ['127.0.0.1'],
            'meta.evil.test' => ['169.254.169.254'],
        ];

        $transport = new RecordingHttpTransport(new HttpResponse(200, '{"id":"msg1"}'));
        $client = $this->createSafeHttpClient($transport, $dnsMap);
        $adapter = new NtfyNotificationAdapter($client);

        // 1. ntfy.sh Cloud mit Bearer-Token & Umlauten im UTF-8-JSON-Payload
        $downMsg = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: '[DOWN] Büro / Ölstand-Sensor',
            body: 'Gerät nicht erreichbar.',
            occurredAt: new DateTimeImmutable('2026-12-08 16:05:00', new DateTimeZone('UTC')),
        );
        $adapter->send([
            'topic' => 'mein-monitoring-alerts',
            'access_token' => 'tk_secret_token_12345',
        ], $downMsg);

        $cloudReq = $transport->getLastRequest();
        self::assertNotNull($cloudReq);
        self::assertSame('https://ntfy.sh/', $cloudReq->target->url);
        self::assertSame('Bearer tk_secret_token_12345', $cloudReq->headers['Authorization'] ?? '');
        /** @var mixed $cloudJson */
        $cloudJson = json_decode((string) $cloudReq->body, true);
        self::assertIsArray($cloudJson);
        self::assertSame('mein-monitoring-alerts', $cloudJson['topic']);
        self::assertSame('[DOWN] Büro / Ölstand-Sensor', $cloudJson['title']);
        self::assertSame(5, $cloudJson['priority']);
        self::assertSame(['rotating_light'], $cloudJson['tags']);

        // 2. Self-Hosted ntfy mit Basic-Auth & UP-Recovery
        $upMsg = new NotificationMessage(
            eventType: NotificationEventType::Up,
            title: '[UP] Büro / Ölstand-Sensor',
            body: 'Wieder erreichbar.',
        );
        $adapter->send([
            'server_url' => 'https://ntfy.example.at/',
            'topic' => 'homelab',
            'username' => 'alerts',
            'password' => 'NtfyPass!2026',
        ], $upMsg);

        $selfReq = $transport->getLastRequest();
        self::assertNotNull($selfReq);
        self::assertSame('https://ntfy.example.at/', $selfReq->target->url);
        self::assertSame('Basic ' . base64_encode('alerts:NtfyPass!2026'), $selfReq->headers['Authorization'] ?? '');
        /** @var mixed $selfJson */
        $selfJson = json_decode((string) $selfReq->body, true);
        self::assertIsArray($selfJson);
        self::assertSame(3, $selfJson['priority']);
        self::assertSame(['white_check_mark'], $selfJson['tags']);

        // 3. SSRF-Schutz (ASVS V1.3.6 / V12.3.1): Plain HTTP & private/Metadata-IPs werden blockiert!
        $callsBeforeSsrf = $transport->getCallCount();
        foreach ([
            ['server_url' => 'http://ntfy.example.at', 'topic' => 'test'],
            ['server_url' => 'https://internal.evil.test', 'topic' => 'test'],
            ['server_url' => 'https://meta.evil.test', 'topic' => 'test'],
            ['server_url' => 'https://192.168.1.10', 'topic' => 'test'],
        ] as $ssrfConfig) {
            try {
                $adapter->send($ssrfConfig, $upMsg);
                self::fail('SSRF-/HTTP-Ziel hätte blockiert werden müssen: ' . $ssrfConfig['server_url']);
            } catch (NotificationDeliveryException) {
                // Erwartet
            }
        }
        self::assertSame($callsBeforeSsrf, $transport->getCallCount());

        // 4. Ungültige Topic-Pfad-Traversal-Versuche & Misch-Auth ablehnen
        try {
            $adapter->validateConfig(['topic' => '../admin']);
            self::fail('Pfad-Traversal im Topic hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            // Erwartet
        }

        try {
            $adapter->validateConfig(['topic' => 'ok', 'access_token' => 'tk_1', 'username' => 'u', 'password' => 'p']);
            self::fail('Gleichzeitige Angabe von Token und Basic-Auth hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            // Erwartet
        }
    }

    /**
     * @param array<string, list<string>> $dnsMap
     */
    private function createSafeHttpClient(RecordingHttpTransport $transport, array $dnsMap): SafeHttpClient
    {
        $resolver = new class ($dnsMap) implements DnsResolverInterface {
            /**
             * @param array<string, list<string>> $map
             */
            public function __construct(private readonly array $map)
            {
            }

            public function resolve(string $host): array
            {
                return $this->map[strtolower($host)] ?? [];
            }
        };

        return new SafeHttpClient($resolver, $transport);
    }
}
