<?php

declare(strict_types=1);

namespace App\Tests\Unit\Mail;

use App\Adapter\Notification\NotificationMessage;
use App\Application\Service\System\FormattedTimestamp;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Mail\DailyDigestMailData;
use App\Infrastructure\Mail\RenderedEmail;
use App\Infrastructure\Mail\SystemMailRenderer;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase;

final class SystemMailRendererTest extends TestCase
{
    private SystemMailRenderer $renderer;
    private FormattedTimestamp $viennaTimestamp;
    private FormattedTimestamp $utcTimestamp;

    protected function setUp(): void
    {
        $this->renderer = SystemMailRenderer::createDefault();
        $this->viennaTimestamp = new FormattedTimestamp(
            localFormatted: '13.12.2026 15:42:10 CET',
            timezoneName: 'Europe/Vienna',
            timezoneAbbr: 'CET',
            utcFormatted: '13.12.2026 14:42:10 UTC',
            utcShort: '14:42:10 UTC',
            isUtc: false,
        );
        $this->utcTimestamp = new FormattedTimestamp(
            localFormatted: '13.12.2026 14:42:10 UTC',
            timezoneName: 'UTC',
            timezoneAbbr: 'UTC',
            utcFormatted: '13.12.2026 14:42:10 UTC',
            utcShort: '14:42:10 UTC',
            isUtc: true,
        );
    }

    public function testRendersDeviceDownAlertWithIconsDarkModeAndEscaping(): void
    {
        $message = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: '[DOWN] Rechenzentrum <script> / Backup-NAS',
            body: "Standort: Rechenzentrum <script>\nGerät: Backup-NAS\nZeitpunkt: 13.12.2026 15:42:10 CET (Europe/Vienna · 14:42:10 UTC)",
            device: null,
            deviceUrl: 'https://monitor.example.test/devices/42',
            context: [
                'location_name' => 'Rechenzentrum <script>alert(1)</script>',
                'device_name' => 'Backup-NAS',
                'placement' => 'Rack B2',
                'status' => 'down',
                'reason' => 'Timeout > 60s & "critical"',
                'metric_summaries' => 'CPU >= 95 %; Disk >= 90 %',
                'fallback_from_channel_label' => 'Pushover Privat',
                'fallback_from_channel_type' => 'pushover',
            ],
            occurredAt: new DateTimeImmutable('2026-12-13 14:42:10', new DateTimeZone('UTC')),
        );

        $rendered = $this->renderer->renderNotification($message, 'Heartbeat Monitoring', $this->viennaTimestamp);

        self::assertStringContainsString('color-scheme: light dark', $rendered->htmlBody);
        self::assertStringContainsString('@media (prefers-color-scheme: dark)', $rendered->htmlBody);
        self::assertStringContainsString('Automatischer E-Mail-Fallback:', $rendered->htmlBody);
        self::assertStringContainsString('Pushover Privat', $rendered->htmlBody);
        self::assertStringContainsString('13.12.2026 15:42:10 CET', $rendered->htmlBody);
        self::assertStringContainsString('UTC: 13.12.2026 14:42:10 UTC', $rendered->htmlBody);
        self::assertStringContainsString('CPU &gt;= 95 %', $rendered->htmlBody);
        self::assertStringContainsString('https://monitor.example.test/devices/42', $rendered->htmlBody);
        self::assertStringNotContainsString('<script>alert(1)</script>', $rendered->htmlBody);
        self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $rendered->htmlBody);

        $this->assertAllCidImagesValidAndNoExternalImages($rendered);
    }

    public function testRejectsUnsafeDeviceUrlAndSuppressesDuplicateUtc(): void
    {
        $message = new NotificationMessage(
            eventType: NotificationEventType::Up,
            title: '[UP] Home / Router',
            body: 'Wieder online',
            device: null,
            deviceUrl: 'javascript:alert(1)',
            context: [
                'location_name' => 'Home',
                'device_name' => 'Router',
                'status' => 'up',
            ],
        );

        $rendered = $this->renderer->renderNotification($message, 'Heartbeat Monitoring', $this->utcTimestamp);

        self::assertStringNotContainsString('javascript:alert(1)', $rendered->htmlBody);
        self::assertStringNotContainsString('Details im Monitoring öffnen', $rendered->htmlBody);
        self::assertStringNotContainsString('UTC: 13.12.2026', $rendered->htmlBody);
        $this->assertAllCidImagesValidAndNoExternalImages($rendered);
    }

    public function testRendersSecurityCveAlertWithShieldIcon(): void
    {
        $message = new NotificationMessage(
            eventType: NotificationEventType::Down,
            title: '[SICHERHEIT] 1 offene Sicherheitslücke (CVE) erkannt: symfony/http-foundation',
            body: "Es wurden sicherheitsrelevante Advisories erkannt:\n- [HIGH] symfony/http-foundation",
            context: ['cve_count' => 1, 'reminder_days' => 7],
        );

        $rendered = $this->renderer->renderNotification($message, 'Heartbeat Monitoring', $this->viennaTimestamp);

        self::assertStringContainsString('cid:status-shield', $rendered->htmlBody);
        self::assertArrayHasKey('status-shield', $rendered->embeddedImages);
        self::assertStringContainsString('Sicherheitsmeldung (CVE)', $rendered->htmlBody);
        $this->assertAllCidImagesValidAndNoExternalImages($rendered);
    }

    public function testRendersDailyDigestHtmlAndPlainText(): void
    {
        $data = new DailyDigestMailData(
            appName: 'Heartbeat Monitoring',
            timestamp: $this->viennaTimestamp,
            totalDevices: 5,
            counts: ['up' => 3, 'warning' => 1, 'down' => 1, 'paused' => 0, 'new' => 0],
            problemDevices: [
                [
                    'status' => 'down',
                    'status_label' => 'DOWN',
                    'location_name' => 'Büro Wien',
                    'device_name' => 'Firewall',
                    'placement' => 'Rack A1',
                    'last_ping_local' => '13.12.2026 15:10 CET',
                    'last_ping_utc' => '14:10 UTC',
                ],
            ],
            locations: [
                ['name' => 'Büro Wien', 'up' => 3, 'warning' => 1, 'down' => 1, 'paused' => 0, 'new' => 0],
            ],
            adminUpdateSection: "- 1 Minor-Update verfügbar: twig/twig",
        );

        $rendered = $this->renderer->renderDailyDigest($data);

        self::assertStringContainsString('Täglicher Statusbericht', $rendered->htmlBody);
        self::assertStringContainsString('Büro Wien', $rendered->htmlBody);
        self::assertStringContainsString('Firewall', $rendered->htmlBody);
        self::assertStringContainsString('twig/twig', $rendered->htmlBody);
        self::assertStringContainsString('13.12.2026 15:42:10 CET', $rendered->textBody);
        self::assertStringContainsString('14:42:10 UTC', $rendered->textBody);
        $this->assertAllCidImagesValidAndNoExternalImages($rendered);
    }

    public function testRendersSmtpTestEmail(): void
    {
        $rendered = $this->renderer->renderSmtpTest('Heartbeat Monitoring', $this->viennaTimestamp, 'admin@example.test');

        self::assertStringContainsString('SMTP-Verbindungstest erfolgreich', $rendered->htmlBody);
        self::assertStringContainsString('admin@example.test', $rendered->htmlBody);
        self::assertStringContainsString('13.12.2026 15:42:10 CET', $rendered->htmlBody);
        self::assertStringContainsString('UTC: 13.12.2026 14:42:10 UTC', $rendered->htmlBody);
        self::assertStringContainsString('13.12.2026 15:42:10 CET (Europe/Vienna · 14:42:10 UTC)', $rendered->textBody);
        $this->assertAllCidImagesValidAndNoExternalImages($rendered);
    }

    private function assertAllCidImagesValidAndNoExternalImages(RenderedEmail $rendered): void
    {
        // Keine externen Bild-URLs in HTML-E-Mails (ASVS V3.4.3)
        self::assertDoesNotMatchRegularExpression('/<img[^>]+src=["\']https?:/i', $rendered->htmlBody);

        preg_match_all('/src=["\']cid:([a-z0-9_-]+)["\']/i', $rendered->htmlBody, $matches);
        $referencedCids = array_unique($matches[1]);
        self::assertNotEmpty($referencedCids, 'Mindestens ein Inline-CID-Icon muss referenziert sein.');

        foreach ($referencedCids as $cid) {
            self::assertArrayHasKey($cid, $rendered->embeddedImages, sprintf('Fehlendes CID-Bild "%s".', $cid));
            $path = $rendered->embeddedImages[$cid];
            self::assertFileExists($path);
            $bytes = file_get_contents($path);
            self::assertIsString($bytes);
            self::assertStringStartsWith("\x89PNG\r\n\x1a\n", $bytes, sprintf('"%s" ist keine gültige PNG-Datei.', $cid));
        }
    }
}
