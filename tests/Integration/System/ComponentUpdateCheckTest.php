<?php

declare(strict_types=1);

namespace App\Tests\Integration\System;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Background\DailyDigestService;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Application\Service\Notification\QuietHoursEvaluator;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Application\Service\System\ComponentUpdateCheckService;
use App\Application\Service\System\ComposerInstalledComponentsProvider;
use App\Application\Service\System\InstalledComponent;
use App\Application\Service\System\InstalledComponentsProviderInterface;
use App\Application\Service\System\InstalledComponentsSnapshot;
use App\Application\Service\System\SemverHelper;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\User;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\NotificationChannelType;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\HttpTransportInterface;
use App\Infrastructure\Http\HttpTransportRequest;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpException;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\FakeNotificationChannelAdapter;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\NullLogger;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

/**
 * Deterministische Integrationstests für T5.6: Komponenten-Update- & CVE-Erinnerungsservice (ADR-14).
 *
 * Verifiziert OWASP ASVS 5.0.0 V8.2.1, V13.2.4, V13.4.5, V15.2.1, V15.2.3 & V16.5.2:
 * - SemVer-Normalisierung, Update-Klassifizierung & Packagist-Advisory-Range-Prüfung
 * - Lokales Inventar via `ComposerInstalledComponentsProvider` ohne Dev-Pakete & ohne Shell-Exec
 * - Harte Host-Allowlist (`packagist.org`, `repo.packagist.org`, `www.php.net`) ohne interne Host-/Nutzerdaten
 * - Sofortiger Admin-Alarm bei CVEs + 7-Tage-Wiederholung (Viewer erhalten niemals CVE- oder Update-Hinweise)
 * - Minor-/Major-Updates exakt 1× je neuer Version im `DailyDigestService` (konfigurierbar)
 * - Quittieren (bis zur nächsten neueren Version), Snooze & Reset
 * - HTTP-Endpunkte `/admin/system-updates*`: `Viewer` erhält `403`, Admin-Check ist rate-limitiert (`429`)
 * - 1× täglicher Cron-Guard & Graceful Degradation bei komplettem API-Ausfall ohne Datenverlust
 */
final class ComponentUpdateCheckTest extends TestCase
{
    public function testSemverHelperAndRealComposerInventoryProvider(): void
    {
        self::assertSame('4.16.1', SemverHelper::normalize('v4.16.1'));
        self::assertSame('8.5.4', SemverHelper::normalize('8.5.4.0'));
        self::assertNull(SemverHelper::normalize('dev-main'));
        self::assertTrue(SemverHelper::isStable('4.16.1'));
        self::assertFalse(SemverHelper::isStable('4.16.1-rc1'));

        self::assertSame(ComponentUpdateType::Patch, SemverHelper::classifyUpdate('8.5.4', '8.5.6'));
        self::assertSame(ComponentUpdateType::Minor, SemverHelper::classifyUpdate('4.16.1', '4.17.0'));
        self::assertSame(ComponentUpdateType::Major, SemverHelper::classifyUpdate('4.16.1', '5.0.0'));
        self::assertNull(SemverHelper::classifyUpdate('4.16.1', '4.16.1'));

        // Packagist affectedVersions Constraints
        self::assertTrue(SemverHelper::matchesAffectedRange('4.16.1', '>=4.0,<4.16.2'));
        self::assertFalse(SemverHelper::matchesAffectedRange('4.16.2', '>=4.0,<4.16.2'));
        self::assertTrue(SemverHelper::matchesAffectedRange('2.1.5', '>=1.0,<1.5.0|>=2.0,<2.3.0'));
        self::assertFalse(SemverHelper::matchesAffectedRange('1.6.0', '>=1.0,<1.5.0|>=2.0,<2.3.0'));

        // Echtes Projekt-Inventar aus composer.json + vendor/composer/installed.json einlesen
        $rootPath = dirname(__DIR__, 3);
        $provider = new ComposerInstalledComponentsProvider($rootPath, '8.5.4');
        $snapshot = $provider->collect();

        self::assertSame('8.5.4', $snapshot->phpVersion);
        self::assertNotEmpty($snapshot->composerPackages);

        $byName = [];
        foreach ($snapshot->composerPackages as $pkg) {
            $byName[$pkg->name] = $pkg;
        }

        // Direkte Produktions-Abhängigkeit muss als isDirect=true erkannt werden
        self::assertArrayHasKey('slim/slim', $byName);
        self::assertTrue($byName['slim/slim']->isDirect);

        // Dev-Abhängigkeiten dürfen nicht im Produktions-Inventar landen
        self::assertArrayNotHasKey('phpunit/phpunit', $byName);
        self::assertArrayNotHasKey('phpstan/phpstan', $byName);
    }

    public function testCveTriggersImmediateAdminAlertAndRepeatsAfterSevenDaysUntilResolved(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);
        $crypto = CryptoService::fromBootstrapConfig(TestDatabaseFactory::createTestConfig());
        $settings = new SettingsService($em, $crypto);
        $settings->seedDefaults();

        $auditLogger = new AuditLogger($em->getConnection(), new NullLogger());
        $authz = new AuthorizationService($auditLogger);
        $rateLimiter = new RateLimiterService($em->getConnection());

        // Admin & Viewer mit jeweils einem Pushover-Kanal anlegen
        $t0 = new DateTimeImmutable('2026-12-08 09:00:00', new DateTimeZone('UTC'));
        $admin = new User('secadmin', 'secadmin@example.test', '$argon2id$hash', UserRole::Admin, $t0);
        $viewer = new User('secviewer', 'secviewer@example.test', '$argon2id$hash', UserRole::Viewer, $t0);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $fakePushover = new FakeNotificationChannelAdapter(NotificationChannelType::Pushover);
        $channelRegistry = new NotificationChannelRegistry([$fakePushover]);
        $channelService = new NotificationChannelService($em, $channelRegistry, $crypto, $authz, $auditLogger);
        $dispatcher = new NotificationDispatcher(
            $em,
            $channelRegistry,
            $channelService,
            new QuietHoursEvaluator(),
            $authz,
            $auditLogger,
            new NullLogger(),
        );

        $channelService->create(
            actor: $admin,
            input: new NotificationChannelInput(
                type: NotificationChannelType::Pushover,
                label: 'Admin-Handy',
                config: ['user_key' => 'u-admin', 'app_token' => 't-admin'],
            ),
            ipAddress: '127.0.0.1',
            now: $t0,
        );
        $channelService->create(
            actor: $viewer,
            input: new NotificationChannelInput(
                type: NotificationChannelType::Pushover,
                label: 'Viewer-Handy',
                config: ['user_key' => 'u-viewer', 'app_token' => 't-viewer'],
            ),
            ipAddress: '127.0.0.1',
            now: $t0,
        );

        // Dynamischer Komponenten-Snapshot (erst betroffene transitive Version 1.2.0, später gefixte 1.2.5)
        $installedVersion = '1.2.0';
        $provider = new class ($installedVersion) implements InstalledComponentsProviderInterface {
            public function __construct(public string $transitiveVersion)
            {
            }

            public function collect(): InstalledComponentsSnapshot
            {
                return new InstalledComponentsSnapshot(
                    phpVersion: '8.5.4',
                    composerPackages: [
                        new InstalledComponent('slim/slim', '4.16.1', true),
                        new InstalledComponent('vendor/transitive-lib', $this->transitiveVersion, false),
                    ],
                );
            }
        };

        $transport = $this->createRoutingTransport([
            'https://packagist.org/api/security-advisories/' => new HttpResponse(
                200,
                json_encode([
                    'advisories' => [
                        'vendor/transitive-lib' => [
                            [
                                'advisoryId' => 'PKSA-2026-0001',
                                'packageName' => 'vendor/transitive-lib',
                                'title' => 'Kritische Speicher-Schwachstelle in transitive-lib',
                                'link' => 'https://github.com/advisories/GHSA-test-1234',
                                'cve' => 'CVE-2026-99999',
                                'affectedVersions' => '>=1.0.0,<1.2.5',
                                'severity' => 'critical',
                            ],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR),
            ),
            'https://www.php.net/releases/index.php' => new HttpResponse(
                200,
                json_encode(['version' => '8.5.4'], JSON_THROW_ON_ERROR),
            ),
            'https://repo.packagist.org/p2/slim/slim.json' => new HttpResponse(
                200,
                json_encode([
                    'packages' => [
                        'slim/slim' => [
                            ['version' => '4.16.1'],
                        ],
                    ],
                ], JSON_THROW_ON_ERROR),
            ),
        ]);

        $httpClient = new SafeHttpClient($this->createPublicDnsResolver(), $transport);

        $service = new ComponentUpdateCheckService(
            $em,
            $settings,
            $httpClient,
            $provider,
            $dispatcher,
            $authz,
            $rateLimiter,
            $auditLogger,
            new NullLogger(),
        );

        // 1. Tag 0: CVE wird erkannt und löst SOFORT einen Admin-Alarm aus (niemals an Viewer!)
        $summary0 = $service->runIfDue($t0, 5);
        self::assertTrue($summary0->executed);
        self::assertFalse($summary0->failed);
        self::assertSame(1, $summary0->cvesFound);
        self::assertSame(0, $summary0->updatesFound);
        self::assertCount(1, $fakePushover->sent);
        self::assertSame('u-admin', $fakePushover->sent[0]['config']['user_key']);
        self::assertStringContainsString('CVE-2026-99999', $fakePushover->sent[0]['message']->body);
        self::assertStringContainsString('vendor/transitive-lib', $fakePushover->sent[0]['message']->body);

        // Alle Outbound-Anfragen blieben strikt innerhalb der Host-Allowlist und ohne interne Hostnamen
        foreach ($transport->requests as $req) {
            self::assertContains($req->target->host, ComponentUpdateCheckService::ALLOWED_HOSTS);
            self::assertStringNotContainsString('ops.example.test', $req->target->url);
            self::assertStringNotContainsString('secadmin', $req->target->url);
        }

        // 2. Gleicher Tag: 1×-täglich-Guard überspringt erneuten Cron-Lauf
        $summarySameDay = $service->runIfDue($t0->modify('+2 hours'), 5);
        self::assertFalse($summarySameDay->executed);
        self::assertSame('already_checked_today', $summarySameDay->skippedReason);
        self::assertCount(1, $fakePushover->sent);

        // 3. Tag +3 (< 7 Tage): Check läuft, aber KEINE erneute CVE-Wiederholung
        $t3 = $t0->modify('+3 days');
        $summary3 = $service->runIfDue($t3, 5);
        self::assertTrue($summary3->executed);
        self::assertSame(1, $summary3->cvesFound);
        self::assertCount(1, $fakePushover->sent);

        // 4. Tag +7 (exakt 7 Tage): CVE-Wiederholungs-Alarm wird genau 1× erneut gesendet
        $t7 = $t0->modify('+7 days');
        $summary7 = $service->runIfDue($t7, 5);
        self::assertTrue($summary7->executed);
        self::assertSame(1, $summary7->cvesFound);
        self::assertCount(2, $fakePushover->sent);

        // 5. Tag +8: Paket wurde auf 1.2.5 aktualisiert -> CVE wird automatisch bereinigt
        $provider->transitiveVersion = '1.2.5';
        $t8 = $t0->modify('+8 days');
        $summary8 = $service->runIfDue($t8, 5);
        self::assertTrue($summary8->executed);
        self::assertSame(0, $summary8->cvesFound);
        self::assertCount(0, $em->getRepository(ComponentUpdate::class)->findAll());
    }

    public function testMinorMajorDigestOncePerVersionAcknowledgeSnoozeAndGracefulDegradation(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);
        $crypto = CryptoService::fromBootstrapConfig(TestDatabaseFactory::createTestConfig());
        $settings = new SettingsService($em, $crypto);
        $settings->seedDefaults();
        $settings->setMany([
            SettingsService::KEY_DIGEST_ENABLED => '1',
            SettingsService::KEY_DIGEST_SEND_TIME => '08:00',
            SettingsService::KEY_DIGEST_TIMEZONE => 'UTC',
            SettingsService::KEY_SMTP_HOST => 'smtp.example.test',
            SettingsService::KEY_SMTP_PORT => '587',
            SettingsService::KEY_SMTP_ENCRYPTION => 'tls',
            SettingsService::KEY_SMTP_FROM_EMAIL => 'monitor@example.test',
        ]);

        $auditLogger = new AuditLogger($em->getConnection(), new NullLogger());
        $authz = new AuthorizationService($auditLogger);
        $rateLimiter = new RateLimiterService($em->getConnection());

        $tDay1 = new DateTimeImmutable('2026-12-08 08:30:00', new DateTimeZone('UTC'));
        $admin = new User('digestadmin', 'digestadmin@example.test', '$argon2id$hash', UserRole::Admin, $tDay1);
        $admin->setDailyDigestEnabled(true, $tDay1);
        $viewer = new User('digestviewer', 'digestviewer@example.test', '$argon2id$hash', UserRole::Viewer, $tDay1);
        $viewer->setDailyDigestEnabled(true, $tDay1);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        // Mail-Transport für DailyDigestService mitschneiden
        $sentEmails = [];
        $mailerFactory = new class ($sentEmails) implements SmtpMailerFactoryInterface {
            /** @param list<Email> $sentEmails */
            public function __construct(public array &$sentEmails)
            {
            }

            public function createTransport(SmtpConfig $config): TransportInterface
            {
                return new class ($this->sentEmails) implements TransportInterface {
                    /** @param list<Email> $sentEmails */
                    public function __construct(private array &$sentEmails)
                    {
                    }

                    public function send(RawMessage $message, ?Envelope $envelope = null): SentMessage
                    {
                        if ($message instanceof Email) {
                            $this->sentEmails[] = $message;
                        }

                        return new SentMessage($message, $envelope ?? Envelope::create($message));
                    }

                    public function __toString(): string
                    {
                        return 'fake://smtp';
                    }
                };
            }
        };

        $emailAdapter = new EmailNotificationAdapter($settings, $mailerFactory);
        $channelRegistry = new NotificationChannelRegistry([$emailAdapter]);
        $channelService = new NotificationChannelService($em, $channelRegistry, $crypto, $authz, $auditLogger);
        $dispatcher = new NotificationDispatcher(
            $em,
            $channelRegistry,
            $channelService,
            new QuietHoursEvaluator(),
            $authz,
            $auditLogger,
            new NullLogger(),
        );

        $provider = new class () implements InstalledComponentsProviderInterface {
            public function collect(): InstalledComponentsSnapshot
            {
                return new InstalledComponentsSnapshot(
                    phpVersion: '8.5.4',
                    composerPackages: [
                        new InstalledComponent('slim/slim', '4.16.1', true),
                    ],
                );
            }
        };

        $slimMinorVersion = '4.17.0';
        $simulateTotalFailure = false;

        $transport = new class ($slimMinorVersion, $simulateTotalFailure) implements HttpTransportInterface {
            public function __construct(
                public string &$slimMinorVersion,
                public bool &$simulateTotalFailure,
            ) {
            }

            public function send(HttpTransportRequest $request): HttpResponse
            {
                if ($this->simulateTotalFailure) {
                    throw new SafeHttpException('Simulierter Netzwerk-Timeout.');
                }

                $url = $request->target->url;
                if (str_starts_with($url, 'https://packagist.org/api/security-advisories/')) {
                    return new HttpResponse(200, '{"advisories":{}}');
                }
                if (str_starts_with($url, 'https://www.php.net/releases/index.php')) {
                    return new HttpResponse(200, json_encode([
                        '8.5' => ['version' => '8.5.6'],
                    ], JSON_THROW_ON_ERROR));
                }
                if ($url === 'https://repo.packagist.org/p2/slim/slim.json') {
                    return new HttpResponse(200, json_encode([
                        'packages' => [
                            'slim/slim' => [
                                ['version' => '4.16.1'],
                                ['version' => $this->slimMinorVersion],
                                ['version' => '5.0.0'],
                                ['version' => '6.0.0-alpha1'], // Pre-Release muss ignoriert werden!
                            ],
                        ],
                    ], JSON_THROW_ON_ERROR));
                }

                return new HttpResponse(404, '{}');
            }
        };

        $httpClient = new SafeHttpClient($this->createPublicDnsResolver(), $transport);

        $updateService = new ComponentUpdateCheckService(
            $em,
            $settings,
            $httpClient,
            $provider,
            $dispatcher,
            $authz,
            $rateLimiter,
            $auditLogger,
            new NullLogger(),
        );

        $deviceService = new DeviceService(
            $em,
            $authz,
            new \App\Application\Service\Schedule\ScheduleService(),
            new \App\Infrastructure\Crypto\TokenGenerator(),
            new \App\Application\Service\Device\SlugGenerator(),
            $auditLogger,
        );

        $digestService = new DailyDigestService(
            $em,
            $settings,
            $emailAdapter,
            $authz,
            $deviceService,
            $auditLogger,
            new NullLogger(),
            $updateService,
        );

        // 1. Tag 1: Check erkennt PHP 8.5.6 (patch), slim/slim 4.17.0 (minor) & 5.0.0 (major); 6.0.0-alpha1 ignoriert
        $summary1 = $updateService->runIfDue($tDay1, 5);
        self::assertTrue($summary1->executed);
        self::assertSame(3, $summary1->updatesFound);
        self::assertSame(0, $summary1->cvesFound);

        // Tagesbericht Tag 1: Admin erhält Update-Abschnitt, Viewer NIEMALS (ASVS V13.4.5)!
        $digest1 = $digestService->sendIfDue($tDay1);
        self::assertTrue($digest1->executed);
        self::assertSame(2, $digest1->sentCount);

        $adminMail1 = $this->findEmailTo($sentEmails, 'digestadmin@example.test');
        $viewerMail1 = $this->findEmailTo($sentEmails, 'digestviewer@example.test');
        self::assertNotNull($adminMail1);
        self::assertNotNull($viewerMail1);

        $adminBody1 = (string) $adminMail1->getTextBody();
        $viewerBody1 = (string) $viewerMail1->getTextBody();
        self::assertStringContainsString('slim/slim', $adminBody1);
        self::assertStringContainsString('4.17.0', $adminBody1);
        self::assertStringContainsString('5.0.0', $adminBody1);
        self::assertStringContainsString('8.5.6', $adminBody1);
        self::assertStringNotContainsString('6.0.0-alpha1', $adminBody1);
        self::assertStringNotContainsString('slim/slim', $viewerBody1);
        self::assertStringNotContainsString('8.5.6', $viewerBody1);

        // 2. Tag 2: Keine neue Version -> reguläre Updates werden NICHT erneut im Tagesbericht gemeldet (1× je Version)
        $sentEmails = [];
        $tDay2 = $tDay1->modify('+1 day');
        $digest2 = $digestService->sendIfDue($tDay2);
        self::assertTrue($digest2->executed);
        $adminMail2 = $this->findEmailTo($sentEmails, 'digestadmin@example.test');
        self::assertNotNull($adminMail2);
        self::assertStringNotContainsString('slim/slim', (string) $adminMail2->getTextBody());

        // 3. Quittieren (acknowledge) von slim/slim 4.17.0 -> Banner zählt es als quittiert
        /** @var ComponentUpdate|null $slimMinorEntity */
        $slimMinorEntity = $em->getRepository(ComponentUpdate::class)->findOneBy([
            'componentType' => ComponentType::Composer,
            'componentName' => 'slim/slim',
            'updateType' => ComponentUpdateType::Minor,
        ]);
        self::assertInstanceOf(ComponentUpdate::class, $slimMinorEntity);
        $slimMinorId = $slimMinorEntity->getId();
        self::assertNotNull($slimMinorId);

        $updateService->acknowledgeForAdmin($admin, $slimMinorId, 'acknowledge', null, '127.0.0.1', $tDay2);
        $bannerAfterAck = $updateService->getAdminBannerSummary($admin, '127.0.0.1', $tDay2);
        self::assertSame(2, $bannerAfterAck['total_open']);
        self::assertSame(1, $bannerAfterAck['acknowledged_count']);

        // 4. Tag 3: Neue Minor-Version 4.18.0 erscheint -> Quittierung für 4.17.0 gilt nicht mehr, erscheint 1× im Digest!
        $slimMinorVersion = '4.18.0';
        $tDay3 = $tDay1->modify('+2 days');
        $summary3 = $updateService->runIfDue($tDay3, 5);
        self::assertTrue($summary3->executed);
        self::assertSame(3, $summary3->updatesFound);

        $sentEmails = [];
        $digest3 = $digestService->sendIfDue($tDay3);
        self::assertTrue($digest3->executed);
        $adminMail3 = $this->findEmailTo($sentEmails, 'digestadmin@example.test');
        self::assertNotNull($adminMail3);
        $adminBody3 = (string) $adminMail3->getTextBody();
        self::assertStringContainsString('4.18.0', $adminBody3);
        self::assertStringNotContainsString('5.0.0', $adminBody3); // Major 5.0.0 war schon gemeldet!

        // 5. Snooze für 5 Tage unterdrückt an Tag +2, nach Ablauf (Tag +6) wieder offen
        $updateService->acknowledgeForAdmin($admin, $slimMinorId, 'snooze', 5, '127.0.0.1', $tDay3);
        self::assertTrue($slimMinorEntity->isSuppressed($tDay3->modify('+2 days')));
        self::assertFalse($slimMinorEntity->isSuppressed($tDay3->modify('+6 days')));

        // 6. Toggle notify_minor = false blendet neue Minor-Updates aus dem Digest aus
        $updateService->acknowledgeForAdmin($admin, $slimMinorId, 'reset', null, '127.0.0.1', $tDay3);
        $slimMinorVersion = '4.19.0';
        $tDay4 = $tDay1->modify('+3 days');
        $updateService->runIfDue($tDay4, 5);
        $updateService->updateSettingsForAdmin($admin, true, false, true, 7, '127.0.0.1', $tDay4);
        self::assertNull($updateService->buildAdminUpdateSection($tDay4));

        // 7. Graceful Degradation (ASVS V16.5.2): Totalausfall aller APIs stürzt nicht ab & löscht keine DB-Einträge!
        $simulateTotalFailure = true;
        $tDay5 = $tDay1->modify('+4 days');
        $failedSummary = $updateService->runIfDue($tDay5, 5);
        self::assertTrue($failedSummary->executed);
        self::assertTrue($failedSummary->failed);
        self::assertCount(3, $em->getRepository(ComponentUpdate::class)->findAll());
    }

    public function testAdminHttpEndpointsEnforceAuthorizationRateLimitAndValidation(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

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
        $admin = new User('httpadmin', 'httpadmin@example.test', $passwordService->hash('Correct-Horse-Battery-99!'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('httpviewer', 'httpviewer@example.test', $passwordService->hash('Correct-Horse-Battery-98!'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);

        $existingUpdate = new ComponentUpdate(
            componentType: ComponentType::Composer,
            componentName: 'twig/twig',
            installedVersion: '3.31.1',
            latestVersion: '3.32.0',
            updateType: ComponentUpdateType::Minor,
            now: $now,
        );
        $em->persist($existingUpdate);
        $em->flush();

        $updateId = $existingUpdate->getId();
        self::assertNotNull($updateId);

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit', false, $now);
        $viewerSession = $sessionService->createSession($viewer, '127.0.0.1', 'PHPUnit', false, $now);

        // 1. Viewer erhält auf allen /admin/system-updates*-Routen strikt 403 (ASVS V8.2.1 / V13.4.5)
        $viewerGet = $this->sendUi($app, 'GET', '/admin/system-updates', $viewerSession->rawSessionToken, $viewerSession->session->getCsrfToken());
        self::assertSame(403, $viewerGet->getStatusCode());

        $viewerCheck = $this->sendUi($app, 'POST', '/admin/system-updates/check', $viewerSession->rawSessionToken, $viewerSession->session->getCsrfToken());
        self::assertSame(403, $viewerCheck->getStatusCode());

        $viewerAck = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/' . $updateId . '/acknowledge',
            $viewerSession->rawSessionToken,
            $viewerSession->session->getCsrfToken(),
            ['action' => 'acknowledge'],
        );
        self::assertSame(403, $viewerAck->getStatusCode());

        $viewerSettings = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/settings',
            $viewerSession->rawSessionToken,
            $viewerSession->session->getCsrfToken(),
            ['enabled' => '0'],
        );
        self::assertSame(403, $viewerSettings->getStatusCode());

        // 2. Admin ruft Liste & Zusammenfassung erfolgreich ab
        $adminGet = $this->sendUi($app, 'GET', '/admin/system-updates', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $adminGet->getStatusCode());
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $adminGet->getHeaderLine('Cache-Control'));

        /** @var array<string, mixed> $listJson */
        $listJson = json_decode((string) $adminGet->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($listJson['summary']);
        self::assertSame(1, $listJson['summary']['total_open']);
        self::assertIsArray($listJson['updates']);
        self::assertCount(1, $listJson['updates']);

        // 3. Admin quittiert das Update via HTTP POST
        $adminAck = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/' . $updateId . '/acknowledge',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['action' => 'acknowledge'],
        );
        self::assertSame(200, $adminAck->getStatusCode());
        /** @var array<string, mixed> $ackJson */
        $ackJson = json_decode((string) $adminAck->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($ackJson['update']);
        self::assertTrue($ackJson['update']['is_suppressed']);
        self::assertSame('3.32.0', $ackJson['update']['acknowledged_version']);

        // Unbekannte Update-ID -> 404
        $missingAck = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/999999/acknowledge',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['action' => 'acknowledge'],
        );
        self::assertSame(404, $missingAck->getStatusCode());

        // 4. Admin-Einstellungen validieren & speichern
        $invalidSettings = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/settings',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['enabled' => '1', 'notify_minor' => '1', 'notify_major' => '0', 'cve_reminder_days' => '0'],
        );
        self::assertSame(422, $invalidSettings->getStatusCode());

        $validSettings = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/settings',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['enabled' => '1', 'notify_minor' => '0', 'notify_major' => '1', 'cve_reminder_days' => '14'],
        );
        self::assertSame(200, $validSettings->getStatusCode());
        /** @var array<string, mixed> $settingsJson */
        $settingsJson = json_decode((string) $validSettings->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($settingsJson['settings']);
        self::assertFalse($settingsJson['settings']['notify_minor']);
        self::assertTrue($settingsJson['settings']['notify_major']);
        self::assertSame(14, $settingsJson['settings']['cve_reminder_days']);

        // 5. Rate-Limit für manuellen Admin-Check (Bucket vorab ausreizen -> 429 + Retry-After, ohne Live-HTTP)
        /** @var RateLimiterService $rateLimiter */
        $rateLimiter = $container->get(RateLimiterService::class);
        $adminId = $admin->getId();
        self::assertNotNull($adminId);
        $bucketKey = sprintf('admin_update_check:%d', $adminId);
        for ($i = 0; $i < ComponentUpdateCheckService::MANUAL_CHECK_MAX_ATTEMPTS; $i++) {
            $rateLimiter->consume(
                $bucketKey,
                ComponentUpdateCheckService::MANUAL_CHECK_MAX_ATTEMPTS,
                ComponentUpdateCheckService::MANUAL_CHECK_WINDOW_SECONDS,
            );
        }

        $rateLimitedRes = $this->sendUi(
            $app,
            'POST',
            '/admin/system-updates/check',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
        );
        self::assertSame(429, $rateLimitedRes->getStatusCode());
        self::assertNotSame('', $rateLimitedRes->getHeaderLine('Retry-After'));
    }

    /**
     * @param array<string, HttpResponse> $responsesByPrefix
     *
     * @return HttpTransportInterface&object{requests: list<HttpTransportRequest>}
     */
    private function createRoutingTransport(array $responsesByPrefix): HttpTransportInterface
    {
        return new class ($responsesByPrefix) implements HttpTransportInterface {
            /** @var list<HttpTransportRequest> */
            public array $requests = [];

            /** @param array<string, HttpResponse> $responsesByPrefix */
            public function __construct(private readonly array $responsesByPrefix)
            {
            }

            public function send(HttpTransportRequest $request): HttpResponse
            {
                $this->requests[] = $request;
                foreach ($this->responsesByPrefix as $prefix => $response) {
                    if (str_starts_with($request->target->url, $prefix)) {
                        return $response;
                    }
                }

                return new HttpResponse(404, '{}');
            }
        };
    }

    private function createPublicDnsResolver(): DnsResolverInterface
    {
        return new class () implements DnsResolverInterface {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        };
    }

    /**
     * @param list<Email> $emails
     */
    private function findEmailTo(array $emails, string $recipient): ?Email
    {
        foreach ($emails as $email) {
            foreach ($email->getTo() as $address) {
                if (strtolower($address->getAddress()) === strtolower($recipient)) {
                    return $email;
                }
            }
        }

        return null;
    }

    /**
     * @param App<ContainerInterface> $app
     * @param array<string, string> $postBody
     */
    private function sendUi(
        App $app,
        string $method,
        string $path,
        string $sessionCookie,
        string $csrfToken,
        array $postBody = [],
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest(
            $method,
            'https://ops.example.test' . $path,
            ['REMOTE_ADDR' => '127.0.0.1'],
        )
            ->withHeader('Host', 'ops.example.test')
            ->withCookieParams(['__Host-hb_session' => $sessionCookie]);

        if ($method !== 'GET') {
            $postBody['_csrf'] = $csrfToken;
            $request = $request
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withParsedBody($postBody);
        }

        return $app->handle($request);
    }
}
