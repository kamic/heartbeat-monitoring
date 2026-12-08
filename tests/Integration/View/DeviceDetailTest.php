<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use App\View\SvgMetricChartBuilder;
use App\View\SvgMetricChartPoint;
use App\View\SvgMetricChartThreshold;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use DOMAttr;
use DOMDocument;
use DOMElement;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Integrations- und Sicherheitstests für T6.3: Geräte-Detailseite (`/devices/{id}`) & lokale SVG-Charts.
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V1.2.1: Kontextgerechte HTML-Ausgabekodierung (XSS in Gerätename, Log-Auszug, Metriken)
 * - V1.3.4: Sichere SVG-Erzeugung ohne Script-Injection, Event-Handler oder Inline-Styles
 * - V8.2.2: IDOR-Schutz (Viewer erhält 403 für fremde/unbekannte Geräte)
 * - V8.2.3: Feld-Level-BOPLA-Schutz (`ping_uuid`, `ping_token`, Standort-`ping_key`, Endpunkt-URLs,
 *   Filter-Regeln & Client-IPs strikt für Viewer ausgeblendet)
 */
final class DeviceDetailTest extends TestCase
{
    public function testSvgMetricChartBuilderEscapesInjectionsAndRendersCspSafeMarkup(): void
    {
        $builder = new SvgMetricChartBuilder();
        $t0 = new DateTimeImmutable('2026-12-08 10:00:00', new DateTimeZone('UTC'));

        $chart = $builder->build(
            metricKey: 'cpu" onload="alert(1)<script>alert(2)</script>',
            unit: '%<script>x</script>',
            rangeKey: '24h',
            points: [
                new SvgMetricChartPoint($t0->modify('-2 hours'), 35.5),
                new SvgMetricChartPoint($t0->modify('-1 hour'), 62.0),
                new SvgMetricChartPoint($t0, 88.25),
            ],
            thresholds: [
                new SvgMetricChartThreshold(80.0, 'warning', 'Warnung > 80<script>alert(3)</script>'),
            ],
            timezone: 'Europe/Vienna',
        );

        self::assertNotNull($chart);
        self::assertSame(3, $chart->pointCount);
        self::assertSame('88,25', $chart->latestValueFormatted);
        self::assertSame('35,5', $chart->minValueFormatted);
        self::assertSame('88,25', $chart->maxValueFormatted);

        $svg = $chart->svgMarkup;
        self::assertStringContainsString('<svg class="metric-chart__svg"', $svg);
        self::assertStringContainsString('<polyline class="metric-chart__line"', $svg);
        self::assertStringContainsString('<polygon class="metric-chart__area"', $svg);
        self::assertStringContainsString('metric-chart__threshold--warning', $svg);

        // ASVS V1.3.4 / V3.4.3: Wohlgeformtes XML ohne <script>, Event-Handler oder Inline-Styles
        self::assertStringNotContainsString('<script', strtolower($svg));
        self::assertStringContainsString('&lt;script&gt;', $svg);

        $dom = new DOMDocument();
        self::assertTrue($dom->loadXML($svg), 'Generiertes SVG muss wohlgeformtes XML sein.');
        foreach ($dom->getElementsByTagName('*') as $element) {
            self::assertInstanceOf(DOMElement::class, $element);
            self::assertNotSame('script', strtolower($element->tagName));
            if ($element->hasAttributes()) {
                foreach ($element->attributes as $attr) {
                    self::assertInstanceOf(DOMAttr::class, $attr);
                    $attrName = strtolower($attr->name);
                    self::assertFalse(
                        str_starts_with($attrName, 'on'),
                        sprintf('Verbotenes Event-Handler-Attribut "%s" im SVG gefunden.', $attrName),
                    );
                    self::assertNotSame('style', $attrName, 'Verbotenes Inline-style-Attribut im SVG gefunden.');
                }
            }
        }

        // Einzelner Messpunkt rendert sauber ohne Division durch 0
        $singleChart = $builder->build(
            metricKey: 'temp_c',
            unit: '°C',
            rangeKey: '7d',
            points: [new SvgMetricChartPoint($t0, 42.0)],
        );
        self::assertNotNull($singleChart);
        self::assertStringContainsString('<circle class="metric-chart__dot"', $singleChart->svgMarkup);
    }

    public function testDeviceDetailPageRendersChartsHistoryRulesAndEnforcesRoleAndBoplaProtection(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settingsService */
        $settingsService = $container->get(SettingsService::class);
        $settingsService->seedDefaults();
        // Gezielt nur Healthchecks & Custom API aktivieren, andere deaktiviert lassen
        $settingsService->set(SettingsService::KEY_ENDPOINT_HEALTHCHECKS, '1');
        $settingsService->set(SettingsService::KEY_ENDPOINT_CUSTOM_API, '1');
        $settingsService->set(SettingsService::KEY_ENDPOINT_UPTIME_KUMA, '0');
        $settingsService->set(SettingsService::KEY_ENDPOINT_WEBHOOK, '0');
        $settingsService->set(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, '0');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $container->get(MetricRuleService::class);
        /** @var HeartbeatIngestionService $ingestionService */
        $ingestionService = $container->get(HeartbeatIngestionService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $locAllowed = $locationService->create($admin, 'Zuhause', '127.0.0.1', $now);
        $locForeign = $locationService->create($admin, 'Büro Geheim', '127.0.0.1', $now);
        $locAllowedId = $locAllowed->getId();
        $locForeignId = $locForeign->getId();
        self::assertNotNull($locAllowedId);
        self::assertNotNull($locForeignId);

        $viewer->assignLocation($locAllowed);
        $em->flush();

        $xssName = 'NAS <script>alert("xss-dev")</script>';
        $devAllowed = $deviceService->create($admin, new DeviceInput(
            locationId: $locAllowedId,
            name: $xssName,
            placement: 'Keller Rack 1',
            description: 'Tägliches ZFS-Backup <b>test</b>',
            scheduleType: ScheduleType::Cron,
            cronExpression: '30 3 * * *',
            cronTimezone: 'Europe/Vienna',
            graceSeconds: 600,
            filterRules: [
                'only_post' => true,
                'body_keywords_fail' => ['CRITICAL'],
                'body_keywords_success' => ['OK'],
            ],
        ), '127.0.0.1', $now);

        $devForeign = $deviceService->create($admin, new DeviceInput(
            locationId: $locForeignId,
            name: 'Geheimer Server',
        ), '127.0.0.1', $now);

        $devAllowedId = $devAllowed->getId();
        $devForeignId = $devForeign->getId();
        self::assertNotNull($devAllowedId);
        self::assertNotNull($devForeignId);

        // Metrik-Regel anlegen
        $metricRuleService->create($admin, $devAllowedId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThan,
            thresholdValue: '85',
            severity: AlertSeverity::Warning,
            description: 'Speicher voll',
        ), '127.0.0.1', $now);

        // Drei historische Heartbeats mit Metriken & XSS-Log-Auszug einspielen
        $ingestionService->ingest($devAllowed, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            signal: PingSignalType::Success,
            durationMs: 120,
            remoteIp: '203.0.113.55',
            httpMethod: 'POST',
            rawBody: 'Backup Lauf 1 OK',
            runId: 'run-001',
            metrics: [
                MetricValue::fromScalar('disk_percent', 64.5, '%'),
                MetricValue::fromScalar('raid_state', 'healthy'),
            ],
            receivedAt: $now->modify('-4 hours'),
        ));

        $ingestionService->ingest($devAllowed, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            signal: PingSignalType::Success,
            durationMs: 145,
            remoteIp: '203.0.113.55',
            httpMethod: 'POST',
            rawBody: 'Backup Lauf 2 OK <img src=x onerror=alert(1)>',
            runId: 'run-002',
            metrics: [
                MetricValue::fromScalar('disk_percent', 78.2, '%'),
                MetricValue::fromScalar('raid_state', 'healthy'),
            ],
            receivedAt: $now->modify('-1 hour'),
        ));

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.77', 'Viewer Browser', true, $now);
        $factory = new ServerRequestFactory();

        // 1. Admin öffnet /devices/{id} (HTML)
        $adminReq = $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devAllowedId . '?range=24h', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $adminRes = $app->handle($adminReq);
        self::assertSame(200, $adminRes->getStatusCode());
        self::assertStringContainsString('text/html', $adminRes->getHeaderLine('Content-Type'));
        $adminHtml = (string) $adminRes->getBody();

        // Status-Banner, XSS-Escaping, deutscher Cron-Text, Metrik-Karten, SVG-Chart, Ping-Historie & Schwellwertregel
        self::assertStringContainsString('NAS &lt;script&gt;alert(&quot;xss-dev&quot;)&lt;/script&gt;', $adminHtml);
        self::assertStringNotContainsString('<script>alert("xss-dev")</script>', $adminHtml);
        self::assertStringNotContainsString('<img src=x onerror=alert(1)>', $adminHtml);
        self::assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;', $adminHtml);
        self::assertStringContainsString('Keller Rack 1', $adminHtml);
        self::assertStringContainsString('30 3 * * *', $adminHtml);
        self::assertStringContainsString('disk_percent', $adminHtml);
        self::assertStringContainsString('78,2', $adminHtml);
        self::assertStringContainsString('healthy', $adminHtml);
        self::assertStringContainsString('<svg class="metric-chart__svg"', $adminHtml);
        self::assertStringContainsString('<polyline class="metric-chart__line"', $adminHtml);
        self::assertStringContainsString('run-002', $adminHtml);
        self::assertStringContainsString('145 ms', $adminHtml);
        self::assertStringContainsString('203.0.113.55', $adminHtml);
        self::assertStringContainsString('Speicher voll', $adminHtml);

        // Admin sieht Endpunkt-URLs der aktivierten Adapter (Healthchecks & Custom API), aber NICHT deaktivierte
        self::assertStringContainsString($devAllowed->getPingUuid(), $adminHtml);
        self::assertStringContainsString($devAllowed->getPingToken(), $adminHtml);
        self::assertStringContainsString($locAllowed->getPingKey(), $adminHtml);
        self::assertStringContainsString('/api/v1/heartbeat', $adminHtml);
        self::assertStringNotContainsString('/api/push/', $adminHtml);
        self::assertStringContainsString('Uptime Kuma Push', $adminHtml); // Hinweis auf deaktivierte Endpunkte
        self::assertStringContainsString('/devices/' . $devAllowedId . '/test-ping', $adminHtml);

        // 2. Viewer öffnet zugewiesenes Gerät /devices/{id} (HTML) -> sieht Metriken/Charts/Historie, aber NULL Secrets (V8.2.3)!
        $viewerReq = $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devAllowedId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.77'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        $viewerRes = $app->handle($viewerReq);
        self::assertSame(200, $viewerRes->getStatusCode());
        $viewerHtml = (string) $viewerRes->getBody();

        self::assertStringContainsString('disk_percent', $viewerHtml);
        self::assertStringContainsString('<svg class="metric-chart__svg"', $viewerHtml);
        self::assertStringContainsString('Backup Lauf 1 OK', $viewerHtml);
        self::assertStringContainsString('Speicher voll', $viewerHtml);

        // BOPLA-Prüfung: keinerlei Tokens, Keys, IPs, Filter-Regeln oder Admin-Aktionen im Viewer-HTML!
        self::assertStringNotContainsString($devAllowed->getPingUuid(), $viewerHtml);
        self::assertStringNotContainsString($devAllowed->getPingToken(), $viewerHtml);
        self::assertStringNotContainsString($locAllowed->getPingKey(), $viewerHtml);
        self::assertStringNotContainsString('203.0.113.55', $viewerHtml);
        self::assertStringNotContainsString('CRITICAL', $viewerHtml);
        self::assertStringNotContainsString('/test-ping', $viewerHtml);
        self::assertStringNotContainsString('/rotate-token', $viewerHtml);
        self::assertStringNotContainsString('/pause', $viewerHtml);
        self::assertStringNotContainsString('/delete', $viewerHtml);

        // 3. Viewer IDOR-Prüfung: fremdes Gerät & nicht-existentes Gerät -> 403 (ASVS V8.2.2)
        foreach (['/devices/' . $devForeignId, '/devices/99999'] as $forbiddenPath) {
            $req = $factory->createServerRequest('GET', 'https://ops.example.test' . $forbiddenPath, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.77'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
            self::assertSame(403, $app->handle($req)->getStatusCode());
        }

        // Viewer darf keinen Test-Ping auslösen -> 403
        $viewerTestPingReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/test-ping', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.77'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken])
            ->withParsedBody(['_csrf' => $viewerSession->session->getCsrfToken()]);
        self::assertSame(403, $app->handle($viewerTestPingReq)->getStatusCode());

        // 4. Admin-PRG-Flows: Test-Ping, Geräte-Pause & Metrik-Regel anlegen/umschalten/löschen
        $testPingReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/test-ping', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody(['_csrf' => $adminSession->session->getCsrfToken()]);
        $testPingRes = $app->handle($testPingReq);
        self::assertSame(303, $testPingRes->getStatusCode());
        self::assertSame('/devices/' . $devAllowedId . '?notice=test_ping_sent', $testPingRes->getHeaderLine('Location'));

        $pauseReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/pause', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $adminSession->session->getCsrfToken(),
                'is_paused' => '1',
                'pause_preset' => '4h',
            ]);
        $pauseRes = $app->handle($pauseReq);
        self::assertSame(303, $pauseRes->getStatusCode());
        self::assertSame('/devices/' . $devAllowedId . '?notice=paused', $pauseRes->getHeaderLine('Location'));

        $ruleCreateReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/metric-rules', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $adminSession->session->getCsrfToken(),
                'metric_key' => 'cpu_temp',
                'operator' => '>=',
                'threshold_value' => '80',
                'severity' => 'down',
                'description' => 'CPU zu heiß',
            ]);
        $ruleCreateRes = $app->handle($ruleCreateReq);
        self::assertSame(303, $ruleCreateRes->getStatusCode());
        self::assertSame('/devices/' . $devAllowedId . '?notice=rule_created#metric-rules', $ruleCreateRes->getHeaderLine('Location'));

        // Ungültige Regel als HTML -> 422 mit Validierungsfehler
        $ruleInvalidReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/metric-rules', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $adminSession->session->getCsrfToken(),
                'metric_key' => 'cpu_temp',
                'operator' => '>',
                'threshold_value' => 'keine-zahl',
                'severity' => 'warning',
            ]);
        $ruleInvalidRes = $app->handle($ruleInvalidReq);
        self::assertSame(422, $ruleInvalidRes->getStatusCode());
        self::assertStringContainsString('text/html', $ruleInvalidRes->getHeaderLine('Content-Type'));
    }
}
