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
        $initialRule = $metricRuleService->create($admin, $devAllowedId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThan,
            thresholdValue: '85',
            severity: AlertSeverity::Warning,
            description: 'Speicher voll',
        ), '127.0.0.1', $now);
        $initialRuleId = $initialRule->getId();
        self::assertNotNull($initialRuleId);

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
        self::assertStringContainsString('data-metric-rule-edit-toggle="' . $initialRuleId . '"', $adminHtml);
        self::assertStringContainsString('id="metric-rule-edit-row-' . $initialRuleId . '"', $adminHtml);
        self::assertStringContainsString('action="/devices/' . $devAllowedId . '/metric-rules/' . $initialRuleId . '"', $adminHtml);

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
        self::assertStringNotContainsString('data-metric-rule-edit-toggle', $viewerHtml);
        self::assertStringNotContainsString('data-metric-rule-edit-row', $viewerHtml);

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

        // Inline-Bearbeitung einer bestehenden Metrik-Regel (E-021):
        // 1) Viewer darf Regel nicht bearbeiten -> 403
        $viewerRuleEditReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/metric-rules/' . $initialRuleId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.77'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $viewerSession->session->getCsrfToken(),
                'metric_key' => 'disk_percent',
                'operator' => '>=',
                'threshold_value' => '90',
                'severity' => 'down',
                'is_enabled' => '1',
                'description' => 'Unzulässig',
            ]);
        self::assertSame(403, $app->handle($viewerRuleEditReq)->getStatusCode());

        // 2) Admin-Update mit Validierungsfehler -> 422 klappt gezielt Edit-Zeile auf, Create-Formular bleibt leer
        $ruleEditInvalidReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/metric-rules/' . $initialRuleId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $adminSession->session->getCsrfToken(),
                'metric_key' => 'disk_percent',
                'operator' => '>=',
                'threshold_value' => 'ungueltig-edit',
                'severity' => 'down',
                'is_enabled' => '0',
                'description' => 'Fehlerhafte Änderung',
            ]);
        $ruleEditInvalidRes = $app->handle($ruleEditInvalidReq);
        self::assertSame(422, $ruleEditInvalidRes->getStatusCode());
        $ruleEditInvalidHtml = (string) $ruleEditInvalidRes->getBody();
        self::assertStringContainsString('data-metric-rule-edit-toggle="' . $initialRuleId . '"', $ruleEditInvalidHtml);
        self::assertStringContainsString('aria-expanded="true"', $ruleEditInvalidHtml);
        self::assertStringContainsString('value="ungueltig-edit"', $ruleEditInvalidHtml);
        self::assertStringNotContainsString('id="metric-rule-edit-row-' . $initialRuleId . '" class="metric-rule-edit-row is-hidden"', $ruleEditInvalidHtml);
        self::assertMatchesRegularExpression('/id="rule-metric-key"[^>]*value=""/', $ruleEditInvalidHtml);

        // 3) Admin-Update gültig inkl. Deaktivieren (is_enabled=0) -> 303 + Persistenz sichtbar
        $ruleEditReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devAllowedId . '/metric-rules/' . $initialRuleId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $adminSession->session->getCsrfToken(),
                'metric_key' => 'mem_percent',
                'operator' => '<=',
                'threshold_value' => '92',
                'severity' => 'down',
                'is_enabled' => '0',
                'description' => 'RAM-Grenze angepasst',
            ]);
        $ruleEditRes = $app->handle($ruleEditReq);
        self::assertSame(303, $ruleEditRes->getStatusCode());
        self::assertSame('/devices/' . $devAllowedId . '?notice=rule_updated#metric-rules', $ruleEditRes->getHeaderLine('Location'));

        $afterEditReq = $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devAllowedId . '?notice=rule_updated', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $afterEditRes = $app->handle($afterEditReq);
        self::assertSame(200, $afterEditRes->getStatusCode());
        $afterEditHtml = (string) $afterEditRes->getBody();
        self::assertStringContainsString('Metrik-Schwellwertregel wurde aktualisiert.', $afterEditHtml);
        self::assertStringContainsString('mem_percent', $afterEditHtml);
        self::assertStringContainsString('&lt;= 92', $afterEditHtml);
        self::assertStringContainsString('RAM-Grenze angepasst', $afterEditHtml);
        self::assertStringContainsString('Deaktiviert', $afterEditHtml);
    }

    public function testMetricsDetailPageConfigurableDisplayAndPrioritizedPreviews(): void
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
        $settingsService->set('setup.completed_at', '2026-12-13T10:00:00Z');
        $settingsService->set('app.name', 'Heartbeat Monitor');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin-m', 'admin-m@example.test', $passwordService->hash('CorrectHorseBatteryStaple#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer-m', 'viewer-m@example.test', $passwordService->hash('CorrectHorseBatteryStaple#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        $locAllowed = $locationService->create($admin, 'Rechenzentrum', '127.0.0.1', $now);
        $locForeign = $locationService->create($admin, 'Fremd-Standort', '127.0.0.1', $now);
        $viewer->assignLocation($locAllowed);
        $em->flush();

        $locAllowedId = $locAllowed->getId() ?? 0;
        $locForeignId = $locForeign->getId() ?? 0;

        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        $dev = $deviceService->create($admin, new DeviceInput(
            locationId: $locAllowedId,
            name: 'Proxmox Node 1',
            placement: 'Rack A',
            slug: 'pve-node-1',
            scheduleType: ScheduleType::Simple,
            intervalSeconds: 300,
            graceSeconds: 120,
        ), '127.0.0.1', $now);
        $devForeign = $deviceService->create($admin, new DeviceInput(
            locationId: $locForeignId,
            name: 'Geheimer Host',
            slug: 'secret-host',
        ), '127.0.0.1', $now);

        $devId = $dev->getId() ?? 0;
        $devForeignId = $devForeign->getId() ?? 0;

        // 10 Metriken einspeisen: alphabetisch vordere aaa_* + wichtige Kern-Metriken (cpu/memory/disk/load/temp)
        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        foreach ([120, 60] as $offsetMinutes) {
            $ts = $now->modify('-' . $offsetMinutes . ' minutes');
            $ingestion->ingest($dev, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::CustomApi,
                signal: PingSignalType::Success,
                remoteIp: '198.51.100.77',
                httpMethod: 'POST',
                metrics: [
                    MetricValue::fromScalar('aaa_metric_1', 1.0, 'stk'),
                    MetricValue::fromScalar('aaa_metric_2', 2.0, 'stk'),
                    MetricValue::fromScalar('aaa_metric_3', 3.0, 'stk'),
                    MetricValue::fromScalar('aaa_metric_4', 4.0, 'stk'),
                    MetricValue::fromScalar('aaa_metric_5', 5.0, 'stk'),
                    MetricValue::fromScalar('cpu_percent', 34.5, '%'),
                    MetricValue::fromScalar('memory_percent', 61.2, '%'),
                    MetricValue::fromScalar('disk_percent', 48.0, '%'),
                    MetricValue::fromScalar('load_1m', 0.85),
                    MetricValue::fromScalar('cpu_temp_c', 52.0, '°C'),
                ],
                receivedAt: $ts,
            ));
        }

        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit', false, $now);
        $viewerSession = $sessionService->createSession($viewer, '127.0.0.1', 'PHPUnit', false, $now);
        $factory = new ServerRequestFactory();

        // 1. Standort-Vorschau zeigt die wichtigsten 4 Metriken (cpu, memory, disk, load) statt aaa_metric_1..4
        $locRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locAllowedId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $locRes->getStatusCode());
        $locHtml = (string) $locRes->getBody();
        self::assertStringContainsString('cpu_percent', $locHtml);
        self::assertStringContainsString('memory_percent', $locHtml);
        self::assertStringContainsString('disk_percent', $locHtml);
        self::assertStringContainsString('load_1m', $locHtml);
        self::assertStringNotContainsString('aaa_metric_1', $locHtml);

        // 2. Geräte-Detailseite (/devices/{id}) ist kompakt (6 von 10 Karten, 4 von 10 Charts) + Link auf /metrics
        $detailRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $detailRes->getStatusCode());
        $detailHtml = (string) $detailRes->getBody();
        self::assertStringContainsString('/devices/' . $devId . '/metrics', $detailHtml);
        self::assertStringContainsString('6 von 10', $detailHtml);
        self::assertStringContainsString('4 von 10', $detailHtml);

        // 3. Neue Metriken-Detailseite (/devices/{id}/metrics) zeigt alle 10 Charts, Matrix & Verlaufstabelle
        $metricsRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId . '/metrics?range=24h', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $metricsRes->getStatusCode());
        $metricsHtml = (string) $metricsRes->getBody();
        self::assertStringContainsString('Metriken &amp; Verlauf', $metricsHtml);
        self::assertStringContainsString('aaa_metric_1', $metricsHtml);
        self::assertStringContainsString('cpu_temp_c', $metricsHtml);
        self::assertStringContainsString('name="preview_keys[]"', $metricsHtml);
        self::assertStringContainsString('name="chart_keys[]"', $metricsHtml);

        // JSON-Endpunkt bestätigt alle 10 Charts & 20 Verlaufseinträge
        $metricsJsonRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId . '/metrics?range=24h', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $metricsJsonRes->getStatusCode());
        /** @var array<string, mixed> $metricsJson */
        $metricsJson = json_decode((string) $metricsJsonRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(10, $metricsJson['charts_count']);
        self::assertSame(20, $metricsJson['history_total']);

        // Filter nach einzelner Metrik (?metric=aaa_metric_1) -> 1 Chart & 2 Verlaufseinträge
        $filteredJsonRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId . '/metrics?range=24h&metric=aaa_metric_1', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $filteredJsonRes->getStatusCode());
        /** @var array<string, mixed> $filteredJson */
        $filteredJson = json_decode((string) $filteredJsonRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(1, $filteredJson['charts_count']);
        self::assertSame(2, $filteredJson['history_total']);

        // 4. Admin speichert benutzerdefinierte Vorschau- & Chart-Auswahl (POST /devices/{id}/metrics/display)
        $saveRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devId . '/metrics/display', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminSession->session->getCsrfToken(),
                    'preview_keys' => ['aaa_metric_1', 'cpu_temp_c'],
                    'chart_keys' => ['aaa_metric_2', 'cpu_temp_c'],
                    'range' => '24h',
                ]),
        );
        self::assertSame(302, $saveRes->getStatusCode());
        self::assertStringContainsString('notice=metrics_saved', $saveRes->getHeaderLine('Location'));

        // Standort-Vorschau übernimmt sofort die konfigurierte Auswahl
        $locCustomRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locAllowedId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        $locCustomHtml = (string) $locCustomRes->getBody();
        self::assertStringContainsString('aaa_metric_1', $locCustomHtml);
        self::assertStringContainsString('cpu_temp_c', $locCustomHtml);
        self::assertStringNotContainsString('memory_percent', $locCustomHtml);

        // Geräte-Detailseite zeigt jetzt 2 von 10 Charts (aaa_metric_2 & cpu_temp_c)
        $detailCustomRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertStringContainsString('2 von 10', (string) $detailCustomRes->getBody());

        // 5. Viewer darf /metrics für erlaubten Standort lesen (ohne Admin-Formular), erhält 403 für fremdes Gerät & 403 für POST
        $viewerMetricsRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devId . '/metrics', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(200, $viewerMetricsRes->getStatusCode());
        self::assertStringNotContainsString('name="preview_keys[]"', (string) $viewerMetricsRes->getBody());

        $viewerForeignRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $devForeignId . '/metrics', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(403, $viewerForeignRes->getStatusCode());

        $viewerPostRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devId . '/metrics/display', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $viewerSession->session->getCsrfToken(),
                    'preview_keys' => ['aaa_metric_1'],
                ]),
        );
        self::assertSame(403, $viewerPostRes->getStatusCode());

        // 6. Reset auf Smart-Default funktioniert
        $resetRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $devId . '/metrics/display', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminSession->session->getCsrfToken(),
                    'reset_default' => '1',
                ]),
        );
        self::assertSame(302, $resetRes->getStatusCode());
        self::assertStringContainsString('notice=metrics_reset', $resetRes->getHeaderLine('Location'));
    }
}
