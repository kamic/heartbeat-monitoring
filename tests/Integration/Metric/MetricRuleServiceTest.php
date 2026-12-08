<?php

declare(strict_types=1);

namespace App\Tests\Integration\Metric;

use App\Application\Security\AuthorizationException;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleNotFoundException;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricRuleValidationException;
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Unit- & Integrationstests für T3.4: `MetricRuleService` & `MetricRuleController`.
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.2.9, V2.2.1, V2.3.2, V8.2.1, V8.2.2 und V15.3.3:
 * - Alle 8 Operatoren (`>`, `>=`, `<`, `<=`, `==`, `!=`, `contains`, `not_contains`) für numerische, Text- & Bool-Werte
 * - Kein Regex-Escaping-Problem (ASVS V1.2.9) und kein PHP-Type-Juggling (`"0e12345" == "0"` ist `false`)
 * - Schweregrad-Aggregation (`DOWN` dominiert `WARNING`, deaktivierte/fehlende Metriken lösen nicht aus)
 * - Validierungsregeln (`V2.2.1`) & Quota-Limit max. 30 Regeln pro Gerät (`V2.3.2`)
 * - CRUD, Cross-Device-Isolation, IDOR- & Admin-Schutz im HTTP-Controller
 */
final class MetricRuleServiceTest extends TestCase
{
    /**
     * @return array<string, array{operator: MetricOperator, threshold: string, metric: MetricValue, expected: bool}>
     */
    public static function operatorEvaluationProvider(): array
    {
        return [
            // >
            'gt triggers above threshold' => [
                'operator' => MetricOperator::GreaterThan,
                'threshold' => '90',
                'metric' => MetricValue::fromScalar('disk_percent', 90.1, '%'),
                'expected' => true,
            ],
            'gt does not trigger at exact threshold' => [
                'operator' => MetricOperator::GreaterThan,
                'threshold' => '90',
                'metric' => MetricValue::fromScalar('disk_percent', 90.0, '%'),
                'expected' => false,
            ],
            'gt ignores non-numeric text safely' => [
                'operator' => MetricOperator::GreaterThan,
                'threshold' => '0',
                'metric' => MetricValue::fromScalar('disk_percent', 'degraded'),
                'expected' => false,
            ],

            // >=
            'gte triggers at exact threshold' => [
                'operator' => MetricOperator::GreaterThanOrEqual,
                'threshold' => '85.5',
                'metric' => MetricValue::fromScalar('cpu_temp', 85.5, 'C'),
                'expected' => true,
            ],
            'gte does not trigger below threshold' => [
                'operator' => MetricOperator::GreaterThanOrEqual,
                'threshold' => '85.5',
                'metric' => MetricValue::fromScalar('cpu_temp', 85.4, 'C'),
                'expected' => false,
            ],

            // <
            'lt triggers below threshold with negative numbers' => [
                'operator' => MetricOperator::LessThan,
                'threshold' => '-2.5',
                'metric' => MetricValue::fromScalar('temp_c', -5.0, 'C'),
                'expected' => true,
            ],
            'lt does not trigger at exact threshold' => [
                'operator' => MetricOperator::LessThan,
                'threshold' => '20',
                'metric' => MetricValue::fromScalar('free_gb', 20),
                'expected' => false,
            ],

            // <=
            'lte triggers at exact threshold' => [
                'operator' => MetricOperator::LessThanOrEqual,
                'threshold' => '10',
                'metric' => MetricValue::fromScalar('free_gb', '10.0'),
                'expected' => true,
            ],
            'lte does not trigger above threshold' => [
                'operator' => MetricOperator::LessThanOrEqual,
                'threshold' => '10',
                'metric' => MetricValue::fromScalar('free_gb', 10.01),
                'expected' => false,
            ],

            // ==
            'eq numeric matches int and float string' => [
                'operator' => MetricOperator::Equal,
                'threshold' => '90.0',
                'metric' => MetricValue::fromScalar('load', 90),
                'expected' => true,
            ],
            'eq numeric normalizes negative zero' => [
                'operator' => MetricOperator::Equal,
                'threshold' => '0',
                'metric' => MetricValue::fromScalar('delta', -0.0),
                'expected' => true,
            ],
            'eq text matches exact case-sensitive string' => [
                'operator' => MetricOperator::Equal,
                'threshold' => 'degraded',
                'metric' => MetricValue::fromScalar('raid_status', 'degraded'),
                'expected' => true,
            ],
            'eq text is case-sensitive' => [
                'operator' => MetricOperator::Equal,
                'threshold' => 'degraded',
                'metric' => MetricValue::fromScalar('raid_status', 'DEGRADED'),
                'expected' => false,
            ],
            'eq bool false matches string false' => [
                'operator' => MetricOperator::Equal,
                'threshold' => 'false',
                'metric' => MetricValue::fromScalar('raid_healthy', false),
                'expected' => true,
            ],
            'eq prevents php magic hash type juggling' => [
                'operator' => MetricOperator::Equal,
                'threshold' => '0',
                'metric' => MetricValue::fromScalar('hash', '0e123456789'),
                'expected' => false,
            ],

            // !=
            'neq numeric triggers on different value' => [
                'operator' => MetricOperator::NotEqual,
                'threshold' => '200',
                'metric' => MetricValue::fromScalar('http_code', 503),
                'expected' => true,
            ],
            'neq numeric does not trigger on equal value' => [
                'operator' => MetricOperator::NotEqual,
                'threshold' => '200.0',
                'metric' => MetricValue::fromScalar('http_code', 200),
                'expected' => false,
            ],
            'neq text triggers on different status' => [
                'operator' => MetricOperator::NotEqual,
                'threshold' => 'healthy',
                'metric' => MetricValue::fromScalar('zfs_pool', 'DEGRADED'),
                'expected' => true,
            ],
            'neq bool triggers when false != true' => [
                'operator' => MetricOperator::NotEqual,
                'threshold' => 'true',
                'metric' => MetricValue::fromScalar('backup_ok', false),
                'expected' => true,
            ],

            // contains (ASVS V1.2.9: literal, kein Regex)
            'contains matches substring case-sensitively' => [
                'operator' => MetricOperator::Contains,
                'threshold' => 'DEGRADED',
                'metric' => MetricValue::fromScalar('raid_msg', 'Pool tank is DEGRADED on disk2'),
                'expected' => true,
            ],
            'contains does not match wrong case' => [
                'operator' => MetricOperator::Contains,
                'threshold' => 'DEGRADED',
                'metric' => MetricValue::fromScalar('raid_msg', 'Pool tank is degraded'),
                'expected' => false,
            ],
            'contains treats regex metacharacters literally' => [
                'operator' => MetricOperator::Contains,
                'threshold' => 'ERR.*FATAL',
                'metric' => MetricValue::fromScalar('log_line', 'ERR something FATAL'),
                'expected' => false,
            ],
            'contains matches literal regex characters when present' => [
                'operator' => MetricOperator::Contains,
                'threshold' => 'ERR.*FATAL',
                'metric' => MetricValue::fromScalar('log_line', 'Code ERR.*FATAL observed'),
                'expected' => true,
            ],

            // not_contains (ASVS V1.2.9: literal, kein Regex)
            'not_contains triggers when expected token missing' => [
                'operator' => MetricOperator::NotContains,
                'threshold' => 'ONLINE',
                'metric' => MetricValue::fromScalar('zfs_state', 'DEGRADED'),
                'expected' => true,
            ],
            'not_contains does not trigger when token present' => [
                'operator' => MetricOperator::NotContains,
                'threshold' => 'ONLINE',
                'metric' => MetricValue::fromScalar('zfs_state', 'Pool ONLINE (0 errors)'),
                'expected' => false,
            ],
            'not_contains treats regex metacharacters literally' => [
                'operator' => MetricOperator::NotContains,
                'threshold' => '.*',
                'metric' => MetricValue::fromScalar('zfs_state', 'ONLINE'),
                'expected' => true,
            ],

            // Non-finite Float-Schutz
            'nan numeric value never triggers' => [
                'operator' => MetricOperator::NotEqual,
                'threshold' => '0',
                'metric' => MetricValue::fromScalar('broken', NAN),
                'expected' => false,
            ],
        ];
    }

    #[DataProvider('operatorEvaluationProvider')]
    public function testAllEightMetricOperators(
        MetricOperator $operator,
        string $threshold,
        MetricValue $metric,
        bool $expected,
    ): void {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $app->getContainer()->get(MetricRuleService::class);

        $location = new Location('Wien', 'ping_key_12345678901234');
        $device = new Device($location, 'NAS', 'nas', '11111111-1111-4111-8111-111111111111', 'ping_token_123456789012');
        $rule = new MetricRule($device, $metric->key, $operator, $threshold, AlertSeverity::Warning, true);

        self::assertSame($expected, $metricRuleService->evaluateRule($rule, $metric));
    }

    public function testEvaluationSeverityPrecedenceDisabledAndMissingMetrics(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $app->getContainer()->get(MetricRuleService::class);

        $location = new Location('Wien', 'ping_key_12345678901234');
        $device = new Device($location, 'Server', 'server', '11111111-1111-4111-8111-111111111111', 'ping_token_123456789012');

        $warnRule = new MetricRule($device, 'disk_percent', MetricOperator::GreaterThan, '80', AlertSeverity::Warning, true);
        $downRule = new MetricRule($device, 'disk_percent', MetricOperator::GreaterThanOrEqual, '95', AlertSeverity::Down, true);
        $disabledRule = new MetricRule($device, 'cpu_temp', MetricOperator::GreaterThan, '50', AlertSeverity::Down, false);
        $missingKeyRule = new MetricRule($device, 'raid_status', MetricOperator::NotEqual, 'ONLINE', AlertSeverity::Down, true);

        $rules = [$warnRule, $downRule, $disabledRule, $missingKeyRule];

        // 1. Alles im grünen Bereich (deaktivierte Regel & fehlendes raid_status lösen NICHT aus!)
        $ok = $metricRuleService->evaluate($rules, [
            MetricValue::fromScalar('disk_percent', 70, '%'),
            MetricValue::fromScalar('cpu_temp', 88, 'C'),
        ]);
        self::assertFalse($ok->hasViolations());
        self::assertNull($ok->highestSeverity);
        self::assertSame(DeviceStatus::Up, $ok->resultingStatus);

        // 2. Nur Warning ausgelöst
        $warn = $metricRuleService->evaluate($rules, [
            MetricValue::fromScalar('disk_percent', 87.5, '%'),
        ]);
        self::assertTrue($warn->hasViolations());
        self::assertCount(1, $warn->matches);
        self::assertSame(AlertSeverity::Warning, $warn->highestSeverity);
        self::assertSame(DeviceStatus::Warning, $warn->resultingStatus);
        self::assertStringContainsString('disk_percent = 87.5 % (> 80) -> WARNING', $warn->matches[0]->summary);

        // 3. Sowohl Warning als auch Down ausgelöst -> Down dominiert
        $down = $metricRuleService->evaluate($rules, [
            MetricValue::fromScalar('disk_percent', 96, '%'),
        ]);
        self::assertTrue($down->hasViolations());
        self::assertCount(2, $down->matches);
        self::assertSame(AlertSeverity::Down, $down->highestSeverity);
        self::assertSame(DeviceStatus::Down, $down->resultingStatus);
    }

    public function testCrudValidationQuotaLimitCrossDeviceAndHttpIdorProtection(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var Connection $connection */
        $connection = $container->get(Connection::class);
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $container->get(MetricRuleService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $loc1 = $locationService->create($admin, 'Wien', '127.0.0.1', $now);
        $loc2 = $locationService->create($admin, 'Graz', '127.0.0.1', $now);
        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        $viewer->assignLocation($loc1);
        $em->flush();

        $dev1 = $deviceService->create($admin, new DeviceInput($loc1Id, 'NAS Wien'), '127.0.0.1', $now);
        $dev2 = $deviceService->create($admin, new DeviceInput($loc2Id, 'NAS Graz'), '127.0.0.1', $now);
        $dev1Id = $dev1->getId();
        $dev2Id = $dev2->getId();
        self::assertNotNull($dev1Id);
        self::assertNotNull($dev2Id);

        // 1. Eingabevalidierung (ASVS V2.2.1)
        try {
            $metricRuleService->create($admin, $dev1Id, new MetricRuleInput(
                metricKey: 'invalid key!',
                operator: MetricOperator::GreaterThan,
                thresholdValue: 'not-a-number',
                description: "Line1\nLine2",
            ), '127.0.0.1', $now);
            self::fail('Ungültige Metrik-Regel hätte abgelehnt werden müssen.');
        } catch (MetricRuleValidationException $e) {
            self::assertCount(3, $e->getErrors());
        }

        // Wissenschaftliche Notation für numerische Operatoren ablehnen
        try {
            $metricRuleService->create($admin, $dev1Id, new MetricRuleInput(
                metricKey: 'disk_percent',
                operator: MetricOperator::GreaterThan,
                thresholdValue: '1e2',
            ), '127.0.0.1', $now);
            self::fail('Wissenschaftliche Notation hätte abgelehnt werden müssen.');
        } catch (MetricRuleValidationException) {
            // Erwartet
        }

        // 2. HTTP CRUD + Audit-Log + DB-Auswertung via evaluateForDevice()
        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.30', 'Viewer Browser', true, $now);
        $factory = new ServerRequestFactory();

        $createReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                'metric_key' => 'disk_percent',
                'operator' => '>',
                'threshold_value' => 90,
                'severity' => 'down',
                'description' => 'Speicher kritisch voll',
                'device_id' => $dev2Id, // Mass-Assignment-Versuch muss ignoriert werden!
            ]);
        $createRes = $app->handle($createReq);
        self::assertSame(201, $createRes->getStatusCode());
        /** @var mixed $createdJson */
        $createdJson = json_decode((string) $createRes->getBody(), true);
        self::assertIsArray($createdJson);
        self::assertIsArray($createdJson['metric_rule']);
        self::assertSame($dev1Id, $createdJson['metric_rule']['device_id']);
        self::assertSame('90', $createdJson['metric_rule']['threshold_value']);
        /** @var int $rule1Id */
        $rule1Id = $createdJson['metric_rule']['id'];

        // Live-Evaluation gegen DB-Regel
        $eval = $metricRuleService->evaluateForDevice($dev1, [MetricValue::fromScalar('disk_percent', 92.4, '%')]);
        self::assertSame(DeviceStatus::Down, $eval->resultingStatus);
        self::assertCount(1, $eval->matches);

        // Update & Toggle per HTTP
        $updateReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules/' . $rule1Id, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                'metric_key' => 'disk_percent',
                'operator' => '>=',
                'threshold_value' => '85',
                'severity' => 'warning',
                'is_enabled' => true,
            ]);
        self::assertSame(200, $app->handle($updateReq)->getStatusCode());

        $toggleReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules/' . $rule1Id . '/toggle', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody(['is_enabled' => false]);
        self::assertSame(200, $app->handle($toggleReq)->getStatusCode());

        // Deaktivierte Regel löst nicht mehr aus
        $evalDisabled = $metricRuleService->evaluateForDevice($dev1, [MetricValue::fromScalar('disk_percent', 99, '%')]);
        self::assertSame(DeviceStatus::Up, $evalDisabled->resultingStatus);

        // 3. Cross-Device-Schutz: Regel von dev1 darf nicht unter dev2 bearbeitet oder gelöscht werden -> 404
        try {
            $metricRuleService->delete($admin, $dev2Id, $rule1Id, '127.0.0.1', $now);
            self::fail('Cross-Device-Löschung hätte MetricRuleNotFoundException auslösen müssen.');
        } catch (MetricRuleNotFoundException) {
            // Erwartet
        }

        // 4. Viewer IDOR- & Rollen-Schutz (ASVS V8.2.1, V8.2.2)
        $viewerListAllowed = $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.30'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        self::assertSame(200, $app->handle($viewerListAllowed)->getStatusCode());

        foreach (['/devices/' . $dev2Id . '/metric-rules', '/devices/99999/metric-rules'] as $forbidden) {
            $req = $factory->createServerRequest('GET', 'https://ops.example.test' . $forbidden, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.30'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
            self::assertSame(403, $app->handle($req)->getStatusCode());
        }

        $viewerWriteReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.30'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $viewerSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken])
            ->withParsedBody(['metric_key' => 'disk', 'operator' => '>', 'threshold_value' => '80']);
        self::assertSame(403, $app->handle($viewerWriteReq)->getStatusCode());

        try {
            $metricRuleService->create($viewer, $dev1Id, new MetricRuleInput('disk', MetricOperator::GreaterThan, '80'), '198.51.100.30', $now);
            self::fail('Viewer darf keine Metrik-Regel anlegen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // 5. Löschen per HTTP -> 200
        $deleteReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $dev1Id . '/metric-rules/' . $rule1Id . '/delete', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        self::assertSame(200, $app->handle($deleteReq)->getStatusCode());

        // Audit-Events wurden geschrieben
        $auditEvents = $connection->fetchFirstColumn("SELECT event_type FROM audit_logs WHERE target_type = 'metric_rule'");
        self::assertContains('metric_rule.created', $auditEvents);
        self::assertContains('metric_rule.updated', $auditEvents);
        self::assertContains('metric_rule.toggled', $auditEvents);
        self::assertContains('metric_rule.deleted', $auditEvents);

        // 6. Geschäftslogik-Limit: max. 30 Metrik-Regeln pro Gerät (ASVS V2.3.2)
        for ($i = 1; $i <= MetricRuleService::MAX_RULES_PER_DEVICE; $i++) {
            $metricRuleService->create($admin, $dev1Id, new MetricRuleInput(
                metricKey: 'metric_' . $i,
                operator: MetricOperator::GreaterThan,
                thresholdValue: (string) $i,
            ), '127.0.0.1', $now);
        }

        try {
            $metricRuleService->create($admin, $dev1Id, new MetricRuleInput(
                metricKey: 'metric_31',
                operator: MetricOperator::GreaterThan,
                thresholdValue: '31',
            ), '127.0.0.1', $now);
            self::fail('31. Metrik-Regel hätte wegen Quota-Limit (ASVS V2.3.2) abgelehnt werden müssen.');
        } catch (MetricRuleValidationException $e) {
            self::assertStringContainsString('maximal 30', $e->getMessage());
        }
    }
}
