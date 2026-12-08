<?php

declare(strict_types=1);

namespace App\Tests\Unit\Notification;

use App\Adapter\Notification\DiscordNotificationAdapter;
use App\Adapter\Notification\GotifyNotificationAdapter;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Adapter\Notification\NotificationDeliveryException;
use App\Adapter\Notification\NotificationMessage;
use App\Adapter\Notification\SlackNotificationAdapter;
use App\Adapter\Notification\TelegramNotificationAdapter;
use App\Adapter\Notification\WebhookNotificationAdapter;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClient;
use App\Tests\Support\RecordingHttpTransport;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Tests für T5.3: Benachrichtigungs-Adapter Teil 2
 * (`TelegramNotificationAdapter`, `GotifyNotificationAdapter`, `DiscordNotificationAdapter`,
 * `SlackNotificationAdapter`, `WebhookNotificationAdapter`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.2.3, V1.3.6, V12.3.1 und V15.3.2:
 * - Korrektes UTF-8-JSON- & Kontext-Escaping (inkl. Slack-mrkdwn & Discord `allowed_mentions`)
 * - Status-Farbkodierung (`DOWN` / `WARNING` / `UP` / `REMINDER` / `DIGEST` / `TEST`)
 * - SSRF-Schutz, harte Host-Allowlists, HTTPS-Zwang & Redirect-Ablehnung (`3xx`)
 * - Keine Secret-/Token-Leaks in Fehlermeldungen & vollständige Registrierung aller 8/8 Kanäle im DI-Container
 */
final class NotificationAdaptersPart2Test extends TestCase
{
    public function testAllEightNotificationAdaptersAreRegisteredInContainer(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var NotificationChannelRegistry $registry */
        $registry = $container->get(NotificationChannelRegistry::class);

        foreach (NotificationChannelType::cases() as $type) {
            self::assertTrue($registry->has($type), sprintf('Adapter "%s" fehlt in NotificationChannelRegistry.', $type->value));
        }

        $overview = $registry->getOverview();
        self::assertCount(8, $overview);
        foreach ($overview as $entry) {
            self::assertTrue($entry['is_registered']);
            self::assertNotSame('', $entry['label']);
            self::assertNotSame('', $entry['description']);
        }
    }

    public function testTelegramAdapterJsonEscapingThreadIdAndErrorHandling(): void
    {
        $dnsMap = ['api.telegram.org' => ['93.184.216.34']];
        $transport = new RecordingHttpTransport(new HttpResponse(200, '{"ok":true,"result":{"message_id":42}}'));
        $adapter = new TelegramNotificationAdapter($this->createSafeHttpClient($transport, $dnsMap));

        $botToken = '123456789:AAH_SecretTelegramBotToken_1234567890';
        $message = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: "[DOWN] Wien / NAS \"01\" <alert>\r\nInjected",
            body: "Pfad C:\\Backups\\täglich\nStatus: *kritisch* & _überfällig_",
            deviceUrl: 'https://ops.example.test/devices/10',
            occurredAt: new DateTimeImmutable('2026-12-08 17:00:00', new DateTimeZone('UTC')),
        );

        $adapter->send([
            'bot_token' => $botToken,
            'chat_id' => '-1001234567890',
            'message_thread_id' => 77,
            'disable_notification' => true,
        ], $message);

        $req = $transport->getLastRequest();
        self::assertNotNull($req);
        self::assertSame('POST', $req->method);
        self::assertSame('https://api.telegram.org/bot' . $botToken . '/sendMessage', $req->target->url);
        self::assertSame('application/json; charset=UTF-8', $req->headers['Content-Type'] ?? '');

        /** @var mixed $decoded */
        $decoded = json_decode((string) $req->body, true);
        self::assertIsArray($decoded);
        self::assertSame('-1001234567890', $decoded['chat_id']);
        self::assertSame(77, $decoded['message_thread_id']);
        self::assertTrue($decoded['disable_notification']);
        self::assertSame(['is_disabled' => true], $decoded['link_preview_options']);
        self::assertArrayNotHasKey('parse_mode', $decoded);
        self::assertIsString($decoded['text']);
        self::assertStringContainsString('[DOWN] Wien / NAS "01" <alert> Injected', $decoded['text']);
        self::assertStringContainsString('Pfad C:\\Backups\\täglich', $decoded['text']);
        self::assertStringContainsString('Details: https://ops.example.test/devices/10', $decoded['text']);

        // Ungültige Konfiguration ablehnen
        foreach ([
            ['bot_token' => 'not-a-token', 'chat_id' => '12345'],
            ['bot_token' => $botToken, 'chat_id' => 'invalid chat!'],
            ['bot_token' => $botToken, 'chat_id' => '12345', 'unknown' => 'x'],
        ] as $invalid) {
            try {
                $adapter->validateConfig($invalid);
                self::fail('Ungültige Telegram-Config hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // Redirect (302) wird nach ASVS V15.3.2 blockiert, ohne das Bot-Token zu leaken
        $redirectTransport = new RecordingHttpTransport(new HttpResponse(302, ''));
        $redirectAdapter = new TelegramNotificationAdapter($this->createSafeHttpClient($redirectTransport, $dnsMap));
        try {
            $redirectAdapter->send(['bot_token' => $botToken, 'chat_id' => '@mein_kanal'], $message);
            self::fail('HTTP 302 hätte abgelehnt werden müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringNotContainsString($botToken, $e->getMessage());
        }

        // API ok=false wirft NotificationDeliveryException ohne Token-Leak
        $errTransport = new RecordingHttpTransport(new HttpResponse(200, '{"ok":false,"description":"Bad Request"}'));
        $errAdapter = new TelegramNotificationAdapter($this->createSafeHttpClient($errTransport, $dnsMap));
        try {
            $errAdapter->send(['bot_token' => $botToken, 'chat_id' => '12345'], $message);
            self::fail('Telegram ok=false hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringNotContainsString($botToken, $e->getMessage());
        }
    }

    public function testGotifyAdapterHeaderAuthPrioritiesAndSsrfProtection(): void
    {
        $dnsMap = [
            'gotify.example.at' => ['93.184.216.35'],
            'internal.evil.test' => ['127.0.0.1'],
            'meta.evil.test' => ['169.254.169.254'],
        ];
        $transport = new RecordingHttpTransport(new HttpResponse(200, '{"id":99}'));
        $adapter = new GotifyNotificationAdapter($this->createSafeHttpClient($transport, $dnsMap));

        $appToken = 'AgotifySecretAppToken_2026';
        $downMsg = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: '[DOWN] Graz / Router "A"',
            body: 'Keine Antwort seit 10 Minuten.',
            deviceUrl: 'https://ops.example.test/devices/2',
        );

        $adapter->send([
            'server_url' => 'https://gotify.example.at/',
            'app_token' => $appToken,
        ], $downMsg);

        $req = $transport->getLastRequest();
        self::assertNotNull($req);
        self::assertSame('https://gotify.example.at/message', $req->target->url);
        // Token im Header statt im Query-String (ASVS V14.2.1)
        self::assertStringNotContainsString($appToken, $req->target->url);
        self::assertSame($appToken, $req->headers['X-Gotify-Key'] ?? '');

        /** @var mixed $decoded */
        $decoded = json_decode((string) $req->body, true);
        self::assertIsArray($decoded);
        self::assertSame('[DOWN] Graz / Router "A"', $decoded['title']);
        self::assertSame(8, $decoded['priority']);
        self::assertIsArray($decoded['extras']);
        self::assertSame(['contentType' => 'text/plain'], $decoded['extras']['client::display'] ?? null);
        self::assertSame(['click' => ['url' => 'https://ops.example.test/devices/2']], $decoded['extras']['client::notification'] ?? null);

        // SSRF- & HTTPS-Schutz (V1.3.6 / V12.3.1)
        $callsBefore = $transport->getCallCount();
        foreach ([
            ['server_url' => 'http://gotify.example.at', 'app_token' => $appToken],
            ['server_url' => 'https://internal.evil.test', 'app_token' => $appToken],
            ['server_url' => 'https://meta.evil.test', 'app_token' => $appToken],
            ['server_url' => 'https://192.168.10.5', 'app_token' => $appToken],
        ] as $blocked) {
            try {
                $adapter->send($blocked, $downMsg);
                self::fail('SSRF-/HTTP-Ziel für Gotify hätte blockiert werden müssen.');
            } catch (NotificationDeliveryException) {
                // Erwartet
            }
        }
        self::assertSame($callsBefore, $transport->getCallCount());

        // HTTP-Fehler ohne App-Token-Leak
        $errTransport = new RecordingHttpTransport(new HttpResponse(401, '{"error":"Unauthorized"}'));
        $errAdapter = new GotifyNotificationAdapter($this->createSafeHttpClient($errTransport, $dnsMap));
        try {
            $errAdapter->send(['server_url' => 'https://gotify.example.at', 'app_token' => $appToken], $downMsg);
            self::fail('HTTP 401 hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringContainsString('HTTP 401', $e->getMessage());
            self::assertStringNotContainsString($appToken, $e->getMessage());
        }
    }

    public function testDiscordAdapterNativeEmbedsStatusColorsAndValidation(): void
    {
        $dnsMap = ['discord.com' => ['93.184.216.36']];
        $transport = new RecordingHttpTransport(new HttpResponse(204, ''));
        $adapter = new DiscordNotificationAdapter($this->createSafeHttpClient($transport, $dnsMap));

        $webhookUrl = 'https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd';
        $device = $this->createSampleDevice();

        $expectedColors = [
            NotificationEventType::Down->value => [NotificationEventType::Down, 0xDC2626],
            NotificationEventType::Warning->value => [NotificationEventType::Warning, 0xD97706],
            NotificationEventType::Up->value => [NotificationEventType::Up, 0x16A34A],
        ];

        foreach ($expectedColors as [$eventType, $expectedColor]) {
            $msg = new NotificationMessage(
                eventType: $eventType,
                title: sprintf('[%s] Wien / NAS "Backup" @everyone', strtoupper($eventType->value)),
                body: "Speicher bei 92%.\n@here bitte prüfen.",
                device: $device,
                deviceUrl: 'https://ops.example.test/devices/7',
                context: ['reason' => 'Metrik disk_percent > 90'],
                occurredAt: new DateTimeImmutable('2026-12-08 18:00:00', new DateTimeZone('UTC')),
            );

            $adapter->send([
                'webhook_url' => $webhookUrl,
                'username' => 'Monitor-Bot',
                'thread_id' => '987654321098765432',
            ], $msg);

            $req = $transport->getLastRequest();
            self::assertNotNull($req);
            self::assertSame($webhookUrl . '?thread_id=987654321098765432', $req->target->url);

            /** @var mixed $decoded */
            $decoded = json_decode((string) $req->body, true);
            self::assertIsArray($decoded);
            self::assertSame('Monitor-Bot', $decoded['username']);
            self::assertSame(['parse' => []], $decoded['allowed_mentions']);
            self::assertIsArray($decoded['embeds']);
            self::assertCount(1, $decoded['embeds']);

            $embed = $decoded['embeds'][0];
            self::assertIsArray($embed);
            self::assertSame($expectedColor, $embed['color']);
            self::assertSame('2026-12-08T18:00:00Z', $embed['timestamp']);
            self::assertSame('https://ops.example.test/devices/7', $embed['url']);
            self::assertStringContainsString('NAS "Backup"', (string) $embed['title']);
            self::assertIsArray($embed['fields']);
            self::assertGreaterThanOrEqual(4, count($embed['fields']));
        }

        // Fremder Host, HTTP oder manipulierter Pfad strikt abgelehnt
        foreach ([
            ['webhook_url' => 'https://evil.example.test/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'],
            ['webhook_url' => 'http://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'],
            ['webhook_url' => 'https://discord.com/api/v10/channels/123/messages'],
            ['webhook_url' => $webhookUrl . '?wait=true'],
        ] as $invalid) {
            try {
                $adapter->validateConfig($invalid);
                self::fail('Ungültige Discord-Webhook-URL hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // Fehler ohne Webhook-URL-Leak
        $errTransport = new RecordingHttpTransport(new HttpResponse(429, '{"message":"rate limited"}'));
        $errAdapter = new DiscordNotificationAdapter($this->createSafeHttpClient($errTransport, $dnsMap));
        try {
            $errAdapter->send(['webhook_url' => $webhookUrl], new NotificationMessage(NotificationEventType::Test, 'Test', 'Body'));
            self::fail('HTTP 429 hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringContainsString('HTTP 429', $e->getMessage());
            self::assertStringNotContainsString('AbCdEfGhIjKlMnOpQrStUvWxYz', $e->getMessage());
        }
    }

    public function testSlackAdapterNativeBlocksColorsMrkdwnEscapingAndErrors(): void
    {
        $dnsMap = ['hooks.slack.com' => ['93.184.216.37']];
        $transport = new RecordingHttpTransport(new HttpResponse(200, 'ok'));
        $adapter = new SlackNotificationAdapter($this->createSafeHttpClient($transport, $dnsMap));

        $webhookUrl = 'https://hooks.slack.com/services/T00000001/B00000002/SuperSecretSlackToken12345';
        $device = $this->createSampleDevice();

        foreach ([
            [NotificationEventType::Down, '#DC2626'],
            [NotificationEventType::Warning, '#D97706'],
            [NotificationEventType::Up, '#16A34A'],
        ] as [$eventType, $expectedHex]) {
            $msg = new NotificationMessage(
                eventType: $eventType,
                title: sprintf('[%s] Wien / NAS', strtoupper($eventType->value)),
                body: 'Achtung <!channel> & <https://evil.test|Klick hier>',
                device: $device,
                deviceUrl: 'https://ops.example.test/devices/7',
                occurredAt: new DateTimeImmutable('2026-12-08 18:10:00', new DateTimeZone('UTC')),
            );

            $adapter->send(['webhook_url' => $webhookUrl], $msg);

            $req = $transport->getLastRequest();
            self::assertNotNull($req);
            self::assertSame($webhookUrl, $req->target->url);

            /** @var mixed $decoded */
            $decoded = json_decode((string) $req->body, true);
            self::assertIsArray($decoded);
            self::assertIsArray($decoded['attachments']);
            self::assertCount(1, $decoded['attachments']);

            $attachment = $decoded['attachments'][0];
            self::assertIsArray($attachment);
            self::assertSame($expectedHex, $attachment['color']);
            self::assertIsArray($attachment['blocks']);

            $blockTypes = array_map(
                static fn (mixed $b): string => is_array($b) && is_string($b['type'] ?? null) ? $b['type'] : '',
                $attachment['blocks'],
            );
            self::assertSame(['header', 'section', 'section', 'actions', 'context'], $blockTypes);

            // ASVS V1.2.3: Slack mrkdwn-Steuerzeichen &, <, > im Body sauber escaped
            $bodyBlock = $attachment['blocks'][2];
            self::assertIsArray($bodyBlock);
            self::assertIsArray($bodyBlock['text']);
            self::assertSame(
                'Achtung &lt;!channel&gt; &amp; &lt;https://evil.test|Klick hier&gt;',
                $bodyBlock['text']['text'],
            );
        }

        // Fremde Hosts / falsche Pfade ablehnen
        foreach ([
            ['webhook_url' => 'https://evil.example.test/services/T1/B2/SuperSecretSlackToken12345'],
            ['webhook_url' => 'http://hooks.slack.com/services/T1/B2/SuperSecretSlackToken12345'],
            ['webhook_url' => 'https://hooks.slack.com/api/chat.postMessage'],
        ] as $invalid) {
            try {
                $adapter->validateConfig($invalid);
                self::fail('Ungültige Slack-Webhook-URL hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // Slack antwortet 200 mit Fehlertext statt "ok"
        $badBodyTransport = new RecordingHttpTransport(new HttpResponse(200, 'invalid_payload'));
        $badBodyAdapter = new SlackNotificationAdapter($this->createSafeHttpClient($badBodyTransport, $dnsMap));
        try {
            $badBodyAdapter->send(['webhook_url' => $webhookUrl], new NotificationMessage(NotificationEventType::Test, 'Test', 'Body'));
            self::fail('Unerwarteter Slack-Body hätte NotificationDeliveryException auslösen müssen.');
        } catch (NotificationDeliveryException $e) {
            self::assertStringNotContainsString('SuperSecretSlackToken12345', $e->getMessage());
        }
    }

    public function testGenericWebhookAdapterJsonPayloadHmacSignatureAuthAndSsrf(): void
    {
        $dnsMap = [
            'hooks.example.at' => ['93.184.216.38'],
            'private.evil.test' => ['10.0.0.5'],
        ];
        $transport = new RecordingHttpTransport(new HttpResponse(202, '{"accepted":true}'));
        $adapter = new WebhookNotificationAdapter($this->createSafeHttpClient($transport, $dnsMap));

        $device = $this->createSampleDevice();
        $secret = 'WebhookHmacSigningSecret_2026_SuperSafe!';
        $bearer = 'wh_bearer_secret_987654';

        $msg = new NotificationMessage(
            eventType: NotificationEventType::Warning,
            title: '[WARNING] Wien / NAS "Main"',
            body: "CPU-Last > 95%\nBitte prüfen.",
            device: $device,
            deviceUrl: 'https://ops.example.test/devices/7',
            context: ['metric' => 'cpu_percent', 'value' => 96.4],
            occurredAt: new DateTimeImmutable('2026-12-08 18:20:00', new DateTimeZone('UTC')),
        );

        $adapter->send([
            'url' => 'https://hooks.example.at/alerts/ingest',
            'bearer_token' => $bearer,
            'signing_secret' => $secret,
            'custom_header_name' => 'X-Tenant-Id',
            'custom_header_value' => 'wien-ops',
        ], $msg);

        $req = $transport->getLastRequest();
        self::assertNotNull($req);
        self::assertSame('POST', $req->method);
        self::assertSame('https://hooks.example.at/alerts/ingest', $req->target->url);
        self::assertSame('Bearer ' . $bearer, $req->headers['Authorization'] ?? '');
        self::assertSame('wien-ops', $req->headers['X-Tenant-Id'] ?? '');
        self::assertSame('warning', $req->headers['X-Heartbeat-Event'] ?? '');

        // Byte-exakte HMAC-SHA256-Signatur-Verifikation über den gesendeten JSON-Body
        $rawBody = (string) $req->body;
        $expectedSig = 'sha256=' . hash_hmac('sha256', $rawBody, $secret);
        self::assertSame($expectedSig, $req->headers['X-Heartbeat-Signature-256'] ?? '');

        /** @var mixed $decoded */
        $decoded = json_decode($rawBody, true);
        self::assertIsArray($decoded);
        self::assertSame(1, $decoded['schema_version']);
        self::assertSame('warning', $decoded['event']);
        self::assertSame('warning', $decoded['severity']);
        self::assertSame('#D97706', $decoded['color']);
        self::assertSame('2026-12-08T18:20:00Z', $decoded['occurred_at']);
        self::assertIsArray($decoded['device']);
        self::assertSame('NAS Hauptserver', $decoded['device']['name']);
        self::assertSame('Wien', $decoded['device']['location']);
        self::assertSame(['metric' => 'cpu_percent', 'value' => 96.4], $decoded['context']);

        // Verbotene Header / Header-Konflikte ablehnen
        foreach ([
            ['url' => 'https://hooks.example.at/a', 'custom_header_name' => 'Host', 'custom_header_value' => 'evil.test'],
            ['url' => 'https://hooks.example.at/a', 'custom_header_name' => 'Content-Length', 'custom_header_value' => '0'],
            ['url' => 'https://hooks.example.at/a', 'custom_header_name' => 'X-Heartbeat-Signature-256', 'custom_header_value' => 'fake'],
            ['url' => 'https://hooks.example.at/a', 'bearer_token' => 'abc', 'custom_header_name' => 'Authorization', 'custom_header_value' => 'Basic x'],
            ['url' => 'https://hooks.example.at/a', 'signing_secret' => 'too-short'],
        ] as $invalid) {
            try {
                $adapter->validateConfig($invalid);
                self::fail('Ungültige Webhook-Konfiguration hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // SSRF & Redirects blockiert
        $callsBefore = $transport->getCallCount();
        foreach ([
            ['url' => 'http://hooks.example.at/alerts'],
            ['url' => 'https://private.evil.test/alerts'],
            ['url' => 'https://127.0.0.1/alerts'],
        ] as $blocked) {
            try {
                $adapter->send($blocked, $msg);
                self::fail('SSRF-/HTTP-Webhook hätte blockiert werden müssen.');
            } catch (NotificationDeliveryException) {
                // Erwartet
            }
        }
        self::assertSame($callsBefore, $transport->getCallCount());

        // HTTP 302 Redirect & HTTP 502 Fehler ohne Secret-Leak
        foreach ([302, 502] as $statusCode) {
            $errTransport = new RecordingHttpTransport(new HttpResponse($statusCode, 'error'));
            $errAdapter = new WebhookNotificationAdapter($this->createSafeHttpClient($errTransport, $dnsMap));
            try {
                $errAdapter->send([
                    'url' => 'https://hooks.example.at/alerts/ingest',
                    'bearer_token' => $bearer,
                    'signing_secret' => $secret,
                ], $msg);
                self::fail(sprintf('HTTP %d hätte NotificationDeliveryException auslösen müssen.', $statusCode));
            } catch (NotificationDeliveryException $e) {
                self::assertStringNotContainsString($bearer, $e->getMessage());
                self::assertStringNotContainsString($secret, $e->getMessage());
            }
        }
    }

    private function createSampleDevice(): Device
    {
        $location = new Location('Wien', str_repeat('a', 32));
        $device = new Device(
            location: $location,
            name: 'NAS Hauptserver',
            slug: 'nas-hauptserver',
            pingUuid: '11111111-2222-4333-8444-555555555555',
            pingToken: str_repeat('b', 32),
        );
        $device->setPlacement('Technikraum');
        $device->updateStatus(DeviceStatus::Warning);

        return $device;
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
