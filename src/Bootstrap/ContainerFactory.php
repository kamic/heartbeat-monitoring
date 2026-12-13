<?php

declare(strict_types=1);

namespace App\Bootstrap;

use App\Adapter\Heartbeat\CustomApiHeartbeatAdapter;
use App\Adapter\Heartbeat\EmailHeartbeatAdapter;
use App\Adapter\Heartbeat\HealthchecksHeartbeatAdapter;
use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Adapter\Heartbeat\UptimeKumaHeartbeatAdapter;
use App\Adapter\Heartbeat\WebhookHeartbeatAdapter;
use App\Adapter\Notification\DiscordNotificationAdapter;
use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\GotifyNotificationAdapter;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Adapter\Notification\NtfyNotificationAdapter;
use App\Adapter\Notification\PushoverNotificationAdapter;
use App\Adapter\Notification\SlackNotificationAdapter;
use App\Adapter\Notification\TelegramNotificationAdapter;
use App\Adapter\Notification\WebhookNotificationAdapter;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountPageViewBuilder;
use App\Application\Service\Account\AccountService;
use App\Application\Service\Account\UserManagementService;
use App\Application\Service\Auth\AuthService;
use App\Application\Service\Auth\PasskeyService;
use App\Application\Service\Auth\RecoveryCodeService;
use App\Application\Service\Auth\TotpService;
use App\Application\Service\Background\CheckEvaluatorService;
use App\Application\Service\Background\DailyDigestService;
use App\Application\Service\Background\DigestUpdateSectionProviderInterface;
use App\Application\Service\Background\RetentionService;
use App\Application\Service\Background\WatchdogService;
use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\CloudBackupOAuthService;
use App\Application\Service\Backup\CloudBackupService;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\Cron\CronCloudBackupRunnerInterface;
use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Cron\CronRunnerService;
use App\Application\Service\Cron\CronUpdateCheckRunnerInterface;
use App\Application\Service\Dashboard\DashboardService;
use App\Application\Service\Device\DeviceDetailService;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Device\SlugGenerator;
use App\Application\Service\Filter\PingFilterService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\Help\HelpDocumentationService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricDisplayConfigService;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Application\Service\Notification\QuietHoursEvaluator;
use App\Application\Service\Schedule\CronGermanTranslator;
use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Application\Service\Setup\SetupService;
use App\Application\Service\System\AdminSettingsService;
use App\Application\Service\System\AuditLogQueryService;
use App\Application\Service\System\ComponentUpdateCheckService;
use App\Application\Service\System\ComposerInstalledComponentsProvider;
use App\Application\Service\System\DeployDatabaseService;
use App\Application\Service\System\InstalledComponentsProviderInterface;
use App\Application\Service\System\SystemTimestampFormatter;
use App\Config\BootstrapConfig;
use App\Http\Controller\AccountController;
use App\Http\Controller\AdminAuditLogController;
use App\Http\Controller\AdminBackupController;
use App\Http\Controller\AdminSettingsController;
use App\Http\Controller\AdminSystemUpdateController;
use App\Http\Controller\AdminUserController;
use App\Http\Controller\AuthController;
use App\Http\Controller\CronController;
use App\Http\Controller\DashboardController;
use App\Http\Controller\DeployMaintenanceController;
use App\Http\Controller\DeviceController;
use App\Http\Controller\HeartbeatPingController;
use App\Http\Controller\HelpController;
use App\Http\Controller\LocationController;
use App\Http\Controller\MetricRuleController;
use App\Http\Controller\NotificationChannelController;
use App\Http\Controller\PasskeyController;
use App\Http\Controller\ScheduleController;
use App\Http\Controller\SetupController;
use App\Http\CookieHelper;
use App\Http\HostPolicy;
use App\Http\Middleware\CsrfMiddleware;
use App\Http\Middleware\ErrorHandlerMiddleware;
use App\Http\Middleware\HostIsolationMiddleware;
use App\Http\Middleware\JsonBodyParsingMiddleware;
use App\Http\Middleware\RequireAdminMiddleware;
use App\Http\Middleware\RequireAuthMiddleware;
use App\Http\Middleware\RequireRecentAuthMiddleware;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Http\Middleware\SessionMiddleware;
use App\Infrastructure\CloudBackup\CloudBackupAdapterRegistry;
use App\Infrastructure\CloudBackup\DropboxBackupAdapter;
use App\Infrastructure\CloudBackup\GoogleDriveBackupAdapter;
use App\Infrastructure\CloudBackup\S3CompatibleBackupAdapter;
use App\Infrastructure\CloudBackup\WebDavBackupAdapter;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\CurlHttpTransport;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpTransportInterface;
use App\Infrastructure\Http\NativeDnsResolver;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\ImapClientInterface;
use App\Infrastructure\Mail\NativeTlsImapClient;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Mail\SymfonySmtpMailerFactory;
use App\Infrastructure\Mail\SystemMailRenderer;
use App\Infrastructure\Persistence\EntityManagerFactory;
use App\View\AppTwigExtension;
use App\View\SvgIconRegistry;
use App\View\SvgMetricChartBuilder;
use App\View\Translator;
use DI\ContainerBuilder;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Monolog\Formatter\JsonFormatter;
use Monolog\Handler\RotatingFileHandler;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Log\LoggerInterface;
use Slim\Psr7\Factory\ResponseFactory;
use Twig\Environment as TwigEnvironment;
use Twig\Loader\FilesystemLoader;

/**
 * Baut den zentralen PHP-DI-Container für die Anwendung auf.
 */
final class ContainerFactory
{
    public static function create(BootstrapConfig $config): ContainerInterface
    {
        $builder = new ContainerBuilder();
        $builder->useAutowiring(true);

        $builder->addDefinitions([
            BootstrapConfig::class => $config,

            ResponseFactoryInterface::class => static fn (): ResponseFactoryInterface => new ResponseFactory(),

            HostPolicy::class => static fn (BootstrapConfig $cfg): HostPolicy => new HostPolicy($cfg),

            CookieHelper::class => static fn (BootstrapConfig $cfg): CookieHelper => new CookieHelper($cfg),

            HostIsolationMiddleware::class => static fn (
                BootstrapConfig $cfg,
                HostPolicy $hostPolicy,
                ResponseFactoryInterface $responseFactory,
            ): HostIsolationMiddleware => new HostIsolationMiddleware($cfg, $hostPolicy, $responseFactory),

            SecurityHeadersMiddleware::class => static fn (
                BootstrapConfig $cfg,
                HostPolicy $hostPolicy,
            ): SecurityHeadersMiddleware => new SecurityHeadersMiddleware($cfg, $hostPolicy),

            ErrorHandlerMiddleware::class => static fn (
                HostPolicy $hostPolicy,
                ResponseFactoryInterface $responseFactory,
                LoggerInterface $logger,
            ): ErrorHandlerMiddleware => new ErrorHandlerMiddleware($hostPolicy, $responseFactory, $logger),

            SettingsService::class => static fn (
                EntityManagerInterface $em,
                CryptoService $crypto,
            ): SettingsService => new SettingsService($em, $crypto),

            AuditLogger::class => static fn (
                Connection $connection,
                LoggerInterface $logger,
            ): AuditLogger => new AuditLogger($connection, $logger),

            RateLimiterService::class => static fn (
                Connection $connection,
            ): RateLimiterService => new RateLimiterService($connection),

            SessionService::class => static fn (
                EntityManagerInterface $em,
                TokenGenerator $tokenGenerator,
                CryptoService $crypto,
                SettingsService $settings,
                AuditLogger $auditLogger,
            ): SessionService => new SessionService($em, $tokenGenerator, $crypto, $settings, $auditLogger),

            SessionMiddleware::class => static fn (
                HostPolicy $hostPolicy,
                CookieHelper $cookieHelper,
                SessionService $sessionService,
                TokenGenerator $tokenGenerator,
            ): SessionMiddleware => new SessionMiddleware($hostPolicy, $cookieHelper, $sessionService, $tokenGenerator),

            CsrfMiddleware::class => static fn (
                BootstrapConfig $cfg,
                HostPolicy $hostPolicy,
                ResponseFactoryInterface $responseFactory,
                AuditLogger $auditLogger,
            ): CsrfMiddleware => new CsrfMiddleware($cfg, $hostPolicy, $responseFactory, $auditLogger),

            JsonBodyParsingMiddleware::class => static fn (
                ResponseFactoryInterface $responseFactory,
            ): JsonBodyParsingMiddleware => new JsonBodyParsingMiddleware($responseFactory),

            AuthorizationService::class => static fn (
                AuditLogger $auditLogger,
            ): AuthorizationService => new AuthorizationService($auditLogger),

            RequireAuthMiddleware::class => static fn (
                ResponseFactoryInterface $responseFactory,
            ): RequireAuthMiddleware => new RequireAuthMiddleware($responseFactory),

            RequireAdminMiddleware::class => static fn (
                AuthorizationService $authorizationService,
                ResponseFactoryInterface $responseFactory,
                AuditLogger $auditLogger,
            ): RequireAdminMiddleware => new RequireAdminMiddleware($authorizationService, $responseFactory, $auditLogger),

            RequireRecentAuthMiddleware::class => static fn (
                SessionService $sessionService,
                ResponseFactoryInterface $responseFactory,
                AuditLogger $auditLogger,
            ): RequireRecentAuthMiddleware => new RequireRecentAuthMiddleware($sessionService, $responseFactory, $auditLogger),

            SetupService::class => static fn (
                BootstrapConfig $cfg,
                EntityManagerInterface $em,
                SettingsService $settings,
                PasswordService $passwordService,
                TokenGenerator $tokenGenerator,
                CryptoService $crypto,
                SessionService $sessionService,
                AuditLogger $auditLogger,
            ): SetupService => new SetupService(
                $cfg,
                $em,
                $settings,
                $passwordService,
                $tokenGenerator,
                $crypto,
                $sessionService,
                $auditLogger,
            ),

            BackupService::class => static fn (
                EntityManagerInterface $em,
                CryptoService $crypto,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): BackupService => new BackupService(
                $em,
                $crypto,
                $authorizationService,
                $auditLogger,
            ),

            CloudBackupAdapterRegistry::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): CloudBackupAdapterRegistry => new CloudBackupAdapterRegistry([
                new GoogleDriveBackupAdapter($httpClient),
                new S3CompatibleBackupAdapter($httpClient),
                new WebDavBackupAdapter($httpClient),
                new DropboxBackupAdapter($httpClient),
            ]),

            CloudBackupService::class => static fn (
                EntityManagerInterface $em,
                SettingsService $settingsService,
                BackupService $backupService,
                CryptoService $crypto,
                CloudBackupAdapterRegistry $adapterRegistry,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
                EmailNotificationAdapter $emailAdapter,
            ): CloudBackupService => new CloudBackupService(
                $em,
                $settingsService,
                $backupService,
                $crypto,
                $adapterRegistry,
                $authorizationService,
                $auditLogger,
                $logger,
                $emailAdapter,
            ),

            CronCloudBackupRunnerInterface::class => static fn (
                CloudBackupService $cloudBackupService,
            ): CronCloudBackupRunnerInterface => $cloudBackupService,

            CloudBackupOAuthService::class => static fn (
                EntityManagerInterface $em,
                SettingsService $settingsService,
                CloudBackupService $cloudBackupService,
                CryptoService $crypto,
                TokenGenerator $tokenGenerator,
                SafeHttpClientInterface $httpClient,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
            ): CloudBackupOAuthService => new CloudBackupOAuthService(
                $em,
                $settingsService,
                $cloudBackupService,
                $crypto,
                $tokenGenerator,
                $httpClient,
                $authorizationService,
                $auditLogger,
                $logger,
            ),

            RestoreService::class => static fn (
                BootstrapConfig $cfg,
                EntityManagerInterface $em,
                SettingsService $settingsService,
                CryptoService $crypto,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): RestoreService => new RestoreService(
                $cfg,
                $em,
                $settingsService,
                $crypto,
                $authorizationService,
                $auditLogger,
            ),

            SetupController::class => static fn (
                SetupService $setupService,
                RestoreService $restoreService,
                AuthorizationService $authorizationService,
                SessionService $sessionService,
                CookieHelper $cookieHelper,
                BootstrapConfig $cfg,
                TwigEnvironment $twig,
            ): SetupController => new SetupController(
                $setupService,
                $restoreService,
                $authorizationService,
                $sessionService,
                $cookieHelper,
                $cfg,
                $twig,
            ),

            TotpService::class => static fn (
                EntityManagerInterface $em,
                CryptoService $crypto,
            ): TotpService => new TotpService($em, $crypto),

            RecoveryCodeService::class => static fn (
                EntityManagerInterface $em,
                TokenGenerator $tokenGenerator,
                PasswordService $passwordService,
                AuditLogger $auditLogger,
            ): RecoveryCodeService => new RecoveryCodeService($em, $tokenGenerator, $passwordService, $auditLogger),

            AuthService::class => static fn (
                EntityManagerInterface $em,
                PasswordService $passwordService,
                CryptoService $crypto,
                TokenGenerator $tokenGenerator,
                RateLimiterService $rateLimiter,
                SessionService $sessionService,
                SettingsService $settings,
                TotpService $totpService,
                RecoveryCodeService $recoveryCodeService,
                AuditLogger $auditLogger,
            ): AuthService => new AuthService(
                $em,
                $passwordService,
                $crypto,
                $tokenGenerator,
                $rateLimiter,
                $sessionService,
                $settings,
                $totpService,
                $recoveryCodeService,
                $auditLogger,
            ),

            AuthController::class => static fn (
                AuthService $authService,
                AuthorizationService $authorizationService,
                SessionService $sessionService,
                CookieHelper $cookieHelper,
                TwigEnvironment $twig,
            ): AuthController => new AuthController(
                $authService,
                $authorizationService,
                $sessionService,
                $cookieHelper,
                $twig,
            ),

            PasskeyService::class => static fn (
                BootstrapConfig $cfg,
                EntityManagerInterface $em,
                CryptoService $crypto,
                TokenGenerator $tokenGenerator,
                SettingsService $settings,
                SessionService $sessionService,
                RecoveryCodeService $recoveryCodeService,
                RateLimiterService $rateLimiter,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): PasskeyService => new PasskeyService(
                $cfg,
                $em,
                $crypto,
                $tokenGenerator,
                $settings,
                $sessionService,
                $recoveryCodeService,
                $rateLimiter,
                $authorizationService,
                $auditLogger,
            ),

            PasskeyController::class => static fn (
                PasskeyService $passkeyService,
                AuthService $authService,
                SessionService $sessionService,
                CookieHelper $cookieHelper,
            ): PasskeyController => new PasskeyController(
                $passkeyService,
                $authService,
                $sessionService,
                $cookieHelper,
            ),

            AccountService::class => static fn (
                EntityManagerInterface $em,
                PasswordService $passwordService,
                SessionService $sessionService,
                SettingsService $settings,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): AccountService => new AccountService(
                $em,
                $passwordService,
                $sessionService,
                $settings,
                $authorizationService,
                $auditLogger,
            ),

            UserManagementService::class => static fn (
                EntityManagerInterface $em,
                AuthorizationService $authorizationService,
                PasswordService $passwordService,
                SessionService $sessionService,
                SettingsService $settings,
                AuditLogger $auditLogger,
            ): UserManagementService => new UserManagementService(
                $em,
                $authorizationService,
                $passwordService,
                $sessionService,
                $settings,
                $auditLogger,
            ),

            AccountPageViewBuilder::class => static fn (
                AccountService $accountService,
                PasskeyService $passkeyService,
                NotificationChannelService $channelService,
                NotificationChannelRegistry $channelRegistry,
                LocationService $locationService,
                DeviceService $deviceService,
                SessionService $sessionService,
                SettingsService $settingsService,
                EntityManagerInterface $em,
            ): AccountPageViewBuilder => new AccountPageViewBuilder(
                $accountService,
                $passkeyService,
                $channelService,
                $channelRegistry,
                $locationService,
                $deviceService,
                $sessionService,
                $settingsService,
                $em,
            ),

            AccountController::class => static fn (
                AccountService $accountService,
                AccountPageViewBuilder $viewBuilder,
                AuthorizationService $authorizationService,
                SessionService $sessionService,
                CookieHelper $cookieHelper,
                TwigEnvironment $twig,
            ): AccountController => new AccountController(
                $accountService,
                $viewBuilder,
                $authorizationService,
                $sessionService,
                $cookieHelper,
                $twig,
            ),

            NotificationChannelController::class => static fn (
                NotificationChannelService $channelService,
                NotificationDispatcher $notificationDispatcher,
                AccountPageViewBuilder $accountViewBuilder,
                AuthorizationService $authorizationService,
                TwigEnvironment $twig,
            ): NotificationChannelController => new NotificationChannelController(
                $channelService,
                $notificationDispatcher,
                $accountViewBuilder,
                $authorizationService,
                $twig,
            ),

            AdminUserController::class => static fn (
                UserManagementService $userManagementService,
                LocationService $locationService,
                SessionService $sessionService,
                SettingsService $settingsService,
                AuthorizationService $authorizationService,
                TwigEnvironment $twig,
            ): AdminUserController => new AdminUserController(
                $userManagementService,
                $locationService,
                $sessionService,
                $settingsService,
                $authorizationService,
                $twig,
            ),

            AdminSettingsService::class => static fn (
                SettingsService $settingsService,
                AuthorizationService $authorizationService,
                EmailNotificationAdapter $emailAdapter,
                ImapPollingService $imapPollingService,
                WatchdogService $watchdogService,
                CronRunnerService $cronRunnerService,
                CronLockService $cronLockService,
                BootstrapConfig $cfg,
                AuditLogger $auditLogger,
                SystemMailRenderer $mailRenderer,
                SystemTimestampFormatter $timestampFormatter,
            ): AdminSettingsService => new AdminSettingsService(
                $settingsService,
                $authorizationService,
                $emailAdapter,
                $imapPollingService,
                $watchdogService,
                $cronRunnerService,
                $cronLockService,
                $cfg,
                $auditLogger,
                $mailRenderer,
                $timestampFormatter,
            ),

            AdminSettingsController::class => static fn (
                AdminSettingsService $adminSettingsService,
                AuthorizationService $authorizationService,
                SessionService $sessionService,
                TwigEnvironment $twig,
            ): AdminSettingsController => new AdminSettingsController(
                $adminSettingsService,
                $authorizationService,
                $sessionService,
                $twig,
            ),

            AuditLogQueryService::class => static fn (
                EntityManagerInterface $em,
                AuthorizationService $authorizationService,
            ): AuditLogQueryService => new AuditLogQueryService(
                $em,
                $authorizationService,
            ),

            AdminAuditLogController::class => static fn (
                AuditLogQueryService $auditLogQueryService,
                SettingsService $settingsService,
                TwigEnvironment $twig,
            ): AdminAuditLogController => new AdminAuditLogController(
                $auditLogQueryService,
                $settingsService,
                $twig,
            ),

            AdminBackupController::class => static fn (
                BackupService $backupService,
                RestoreService $restoreService,
                SettingsService $settingsService,
                SessionService $sessionService,
                AuthorizationService $authorizationService,
                CookieHelper $cookieHelper,
                TwigEnvironment $twig,
                CloudBackupService $cloudBackupService,
                CloudBackupOAuthService $cloudBackupOAuthService,
            ): AdminBackupController => new AdminBackupController(
                $backupService,
                $restoreService,
                $settingsService,
                $sessionService,
                $authorizationService,
                $cookieHelper,
                $twig,
                $cloudBackupService,
                $cloudBackupOAuthService,
            ),

            LocationService::class => static fn (
                EntityManagerInterface $em,
                AuthorizationService $authorizationService,
                TokenGenerator $tokenGenerator,
                AuditLogger $auditLogger,
            ): LocationService => new LocationService(
                $em,
                $authorizationService,
                $tokenGenerator,
                $auditLogger,
            ),

            MetricDisplayConfigService::class => static fn (): MetricDisplayConfigService => new MetricDisplayConfigService(),

            DashboardService::class => static fn (
                LocationService $locationService,
                DeviceService $deviceService,
                CronLockService $cronLockService,
                ComponentUpdateCheckService $updateCheckService,
                SettingsService $settingsService,
                BootstrapConfig $cfg,
                EntityManagerInterface $em,
                MetricDisplayConfigService $metricDisplayConfigService,
            ): DashboardService => new DashboardService(
                $locationService,
                $deviceService,
                $cronLockService,
                $updateCheckService,
                $settingsService,
                $cfg,
                $em,
                $metricDisplayConfigService,
            ),

            DashboardController::class => static fn (
                DashboardService $dashboardService,
                TwigEnvironment $twig,
            ): DashboardController => new DashboardController(
                $dashboardService,
                $twig,
            ),

            HelpDocumentationService::class => static fn (
                BootstrapConfig $cfg,
                SettingsService $settingsService,
                HeartbeatAdapterRegistry $adapterRegistry,
            ): HelpDocumentationService => new HelpDocumentationService(
                $cfg,
                $settingsService,
                $adapterRegistry,
            ),

            HelpController::class => static fn (
                HelpDocumentationService $helpService,
                TwigEnvironment $twig,
            ): HelpController => new HelpController(
                $helpService,
                $twig,
            ),

            LocationController::class => static fn (
                LocationService $locationService,
                AuthorizationService $authorizationService,
                DashboardService $dashboardService,
                SettingsService $settingsService,
                TwigEnvironment $twig,
            ): LocationController => new LocationController(
                $locationService,
                $authorizationService,
                $dashboardService,
                $settingsService,
                $twig,
            ),

            CronGermanTranslator::class => static fn (): CronGermanTranslator => new CronGermanTranslator(),

            ScheduleService::class => static fn (
                CronGermanTranslator $translator,
            ): ScheduleService => new ScheduleService($translator),

            ScheduleController::class => static fn (
                ScheduleService $scheduleService,
                AuthorizationService $authorizationService,
            ): ScheduleController => new ScheduleController($scheduleService, $authorizationService),

            SlugGenerator::class => static fn (): SlugGenerator => new SlugGenerator(),

            DeviceService::class => static fn (
                EntityManagerInterface $em,
                AuthorizationService $authorizationService,
                ScheduleService $scheduleService,
                TokenGenerator $tokenGenerator,
                SlugGenerator $slugGenerator,
                AuditLogger $auditLogger,
            ): DeviceService => new DeviceService(
                $em,
                $authorizationService,
                $scheduleService,
                $tokenGenerator,
                $slugGenerator,
                $auditLogger,
            ),

            DeviceDetailService::class => static fn (
                EntityManagerInterface $em,
                DeviceService $deviceService,
                LocationService $locationService,
                MetricRuleService $metricRuleService,
                HeartbeatAdapterRegistry $adapterRegistry,
                HeartbeatIngestionService $ingestionService,
                CronGermanTranslator $cronTranslator,
                SvgMetricChartBuilder $chartBuilder,
                SettingsService $settingsService,
                AuthorizationService $authorizationService,
                BootstrapConfig $cfg,
                MetricDisplayConfigService $metricDisplayConfigService,
                AuditLogger $auditLogger,
            ): DeviceDetailService => new DeviceDetailService(
                $em,
                $deviceService,
                $locationService,
                $metricRuleService,
                $adapterRegistry,
                $ingestionService,
                $cronTranslator,
                $chartBuilder,
                $settingsService,
                $authorizationService,
                $cfg,
                $metricDisplayConfigService,
                $auditLogger,
            ),

            DeviceController::class => static fn (
                DeviceService $deviceService,
                DeviceDetailService $deviceDetailService,
                LocationService $locationService,
                ScheduleService $scheduleService,
                SettingsService $settingsService,
                AuthorizationService $authorizationService,
                TwigEnvironment $twig,
            ): DeviceController => new DeviceController(
                $deviceService,
                $deviceDetailService,
                $locationService,
                $scheduleService,
                $settingsService,
                $authorizationService,
                $twig,
            ),

            PingFilterService::class => static fn (): PingFilterService => new PingFilterService(),

            MetricRuleService::class => static fn (
                EntityManagerInterface $em,
                DeviceService $deviceService,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): MetricRuleService => new MetricRuleService(
                $em,
                $deviceService,
                $authorizationService,
                $auditLogger,
            ),

            MetricRuleController::class => static fn (
                MetricRuleService $metricRuleService,
                DeviceDetailService $deviceDetailService,
                AuthorizationService $authorizationService,
                TwigEnvironment $twig,
            ): MetricRuleController => new MetricRuleController(
                $metricRuleService,
                $deviceDetailService,
                $authorizationService,
                $twig,
            ),

            SmtpMailerFactoryInterface::class => static fn (): SmtpMailerFactoryInterface => new SymfonySmtpMailerFactory(),

            SystemTimestampFormatter::class => static fn (
                SettingsService $settingsService,
            ): SystemTimestampFormatter => new SystemTimestampFormatter($settingsService),

            SystemMailRenderer::class => static fn (
                TwigEnvironment $twig,
                BootstrapConfig $cfg,
            ): SystemMailRenderer => new SystemMailRenderer(
                $twig,
                $cfg->rootPath . '/resources/mail/icons',
            ),

            EmailNotificationAdapter::class => static fn (
                SettingsService $settingsService,
                SmtpMailerFactoryInterface $mailerFactory,
                SystemMailRenderer $mailRenderer,
                SystemTimestampFormatter $timestampFormatter,
            ): EmailNotificationAdapter => new EmailNotificationAdapter(
                $settingsService,
                $mailerFactory,
                $mailRenderer,
                $timestampFormatter,
            ),

            PushoverNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): PushoverNotificationAdapter => new PushoverNotificationAdapter($httpClient),

            NtfyNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): NtfyNotificationAdapter => new NtfyNotificationAdapter($httpClient),

            TelegramNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): TelegramNotificationAdapter => new TelegramNotificationAdapter($httpClient),

            GotifyNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): GotifyNotificationAdapter => new GotifyNotificationAdapter($httpClient),

            DiscordNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): DiscordNotificationAdapter => new DiscordNotificationAdapter($httpClient),

            SlackNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): SlackNotificationAdapter => new SlackNotificationAdapter($httpClient),

            WebhookNotificationAdapter::class => static fn (
                SafeHttpClientInterface $httpClient,
            ): WebhookNotificationAdapter => new WebhookNotificationAdapter($httpClient),

            NotificationChannelRegistry::class => static fn (
                EmailNotificationAdapter $emailAdapter,
                PushoverNotificationAdapter $pushoverAdapter,
                NtfyNotificationAdapter $ntfyAdapter,
                TelegramNotificationAdapter $telegramAdapter,
                GotifyNotificationAdapter $gotifyAdapter,
                DiscordNotificationAdapter $discordAdapter,
                SlackNotificationAdapter $slackAdapter,
                WebhookNotificationAdapter $webhookAdapter,
            ): NotificationChannelRegistry => new NotificationChannelRegistry([
                $emailAdapter,
                $pushoverAdapter,
                $ntfyAdapter,
                $telegramAdapter,
                $gotifyAdapter,
                $discordAdapter,
                $slackAdapter,
                $webhookAdapter,
            ]),

            QuietHoursEvaluator::class => static fn (): QuietHoursEvaluator => new QuietHoursEvaluator(),

            NotificationChannelService::class => static fn (
                EntityManagerInterface $em,
                NotificationChannelRegistry $channelRegistry,
                CryptoService $crypto,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
            ): NotificationChannelService => new NotificationChannelService(
                $em,
                $channelRegistry,
                $crypto,
                $authorizationService,
                $auditLogger,
            ),

            NotificationDispatcher::class => static fn (
                EntityManagerInterface $em,
                NotificationChannelRegistry $channelRegistry,
                NotificationChannelService $channelService,
                QuietHoursEvaluator $quietHoursEvaluator,
                AuthorizationService $authorizationService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
                SystemTimestampFormatter $timestampFormatter,
            ): NotificationDispatcher => new NotificationDispatcher(
                $em,
                $channelRegistry,
                $channelService,
                $quietHoursEvaluator,
                $authorizationService,
                $auditLogger,
                $logger,
                $timestampFormatter,
            ),

            CheckEvaluatorService::class => static fn (
                EntityManagerInterface $em,
                DeviceService $deviceService,
                NotificationDispatcher $notificationDispatcher,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
            ): CheckEvaluatorService => new CheckEvaluatorService(
                $em,
                $deviceService,
                $notificationDispatcher,
                $auditLogger,
                $logger,
            ),

            InstalledComponentsProviderInterface::class => static fn (
                BootstrapConfig $cfg,
            ): InstalledComponentsProviderInterface => new ComposerInstalledComponentsProvider($cfg->rootPath),

            ComponentUpdateCheckService::class => static fn (
                EntityManagerInterface $em,
                SettingsService $settingsService,
                SafeHttpClientInterface $httpClient,
                InstalledComponentsProviderInterface $componentsProvider,
                NotificationDispatcher $notificationDispatcher,
                AuthorizationService $authorizationService,
                RateLimiterService $rateLimiter,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
            ): ComponentUpdateCheckService => new ComponentUpdateCheckService(
                $em,
                $settingsService,
                $httpClient,
                $componentsProvider,
                $notificationDispatcher,
                $authorizationService,
                $rateLimiter,
                $auditLogger,
                $logger,
            ),

            DigestUpdateSectionProviderInterface::class => static fn (
                ComponentUpdateCheckService $updateCheckService,
            ): DigestUpdateSectionProviderInterface => $updateCheckService,

            CronUpdateCheckRunnerInterface::class => static fn (
                ComponentUpdateCheckService $updateCheckService,
            ): CronUpdateCheckRunnerInterface => $updateCheckService,

            AdminSystemUpdateController::class => static fn (
                ComponentUpdateCheckService $updateCheckService,
                SettingsService $settingsService,
                AuthorizationService $authorizationService,
                TwigEnvironment $twig,
            ): AdminSystemUpdateController => new AdminSystemUpdateController(
                $updateCheckService,
                $settingsService,
                $authorizationService,
                $twig,
            ),

            DailyDigestService::class => static fn (
                EntityManagerInterface $em,
                SettingsService $settingsService,
                EmailNotificationAdapter $emailAdapter,
                AuthorizationService $authorizationService,
                DeviceService $deviceService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
                DigestUpdateSectionProviderInterface $updateSectionProvider,
                SystemMailRenderer $mailRenderer,
                SystemTimestampFormatter $timestampFormatter,
            ): DailyDigestService => new DailyDigestService(
                $em,
                $settingsService,
                $emailAdapter,
                $authorizationService,
                $deviceService,
                $auditLogger,
                $logger,
                $updateSectionProvider,
                $mailRenderer,
                $timestampFormatter,
            ),

            WatchdogService::class => static fn (
                SettingsService $settingsService,
                SafeHttpClientInterface $httpClient,
                LoggerInterface $logger,
            ): WatchdogService => new WatchdogService(
                $settingsService,
                $httpClient,
                $logger,
            ),

            RetentionService::class => static fn (
                Connection $connection,
                SettingsService $settingsService,
                RateLimiterService $rateLimiter,
                SessionService $sessionService,
                AuditLogger $auditLogger,
            ): RetentionService => new RetentionService(
                $connection,
                $settingsService,
                $rateLimiter,
                $sessionService,
                $auditLogger,
            ),

            CronLockService::class => static fn (
                Connection $connection,
            ): CronLockService => new CronLockService($connection),

            CronRunnerService::class => static fn (
                CronLockService $lockService,
                SettingsService $settingsService,
                CryptoService $cryptoService,
                TokenGenerator $tokenGenerator,
                ImapPollingService $imapPollingService,
                CheckEvaluatorService $checkEvaluatorService,
                WatchdogService $watchdogService,
                DailyDigestService $dailyDigestService,
                RetentionService $retentionService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
                CronUpdateCheckRunnerInterface $updateCheckRunner,
                CronCloudBackupRunnerInterface $cloudBackupRunner,
            ): CronRunnerService => new CronRunnerService(
                $lockService,
                $settingsService,
                $cryptoService,
                $tokenGenerator,
                $imapPollingService,
                $checkEvaluatorService,
                $watchdogService,
                $dailyDigestService,
                $retentionService,
                $auditLogger,
                $logger,
                $updateCheckRunner,
                null,
                $cloudBackupRunner,
            ),

            CronController::class => static fn (
                CronRunnerService $cronRunnerService,
                RateLimiterService $rateLimiter,
                AuditLogger $auditLogger,
            ): CronController => new CronController(
                $cronRunnerService,
                $rateLimiter,
                $auditLogger,
            ),

            DeployDatabaseService::class => static fn (
                BootstrapConfig $cfg,
                EntityManagerInterface $em,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
            ): DeployDatabaseService => new DeployDatabaseService(
                $cfg,
                $em,
                $auditLogger,
                $logger,
            ),

            DeployMaintenanceController::class => static fn (
                DeployDatabaseService $deployDatabaseService,
            ): DeployMaintenanceController => new DeployMaintenanceController(
                $deployDatabaseService,
            ),

            HeartbeatIngestionService::class => static fn (
                EntityManagerInterface $em,
                SettingsService $settingsService,
                RateLimiterService $rateLimiter,
                PingFilterService $pingFilterService,
                MetricRuleService $metricRuleService,
                ScheduleService $scheduleService,
                DeviceService $deviceService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
                NotificationDispatcher $notificationDispatcher,
            ): HeartbeatIngestionService => new HeartbeatIngestionService(
                $em,
                $settingsService,
                $rateLimiter,
                $pingFilterService,
                $metricRuleService,
                $scheduleService,
                $deviceService,
                $auditLogger,
                $logger,
                [$notificationDispatcher],
            ),

            HealthchecksHeartbeatAdapter::class => static fn (
                DeviceService $deviceService,
                HeartbeatIngestionService $ingestionService,
            ): HealthchecksHeartbeatAdapter => new HealthchecksHeartbeatAdapter(
                $deviceService,
                $ingestionService,
            ),

            UptimeKumaHeartbeatAdapter::class => static fn (
                DeviceService $deviceService,
                HeartbeatIngestionService $ingestionService,
            ): UptimeKumaHeartbeatAdapter => new UptimeKumaHeartbeatAdapter(
                $deviceService,
                $ingestionService,
            ),

            CustomApiHeartbeatAdapter::class => static fn (
                DeviceService $deviceService,
                HeartbeatIngestionService $ingestionService,
            ): CustomApiHeartbeatAdapter => new CustomApiHeartbeatAdapter(
                $deviceService,
                $ingestionService,
            ),

            WebhookHeartbeatAdapter::class => static fn (
                DeviceService $deviceService,
                HeartbeatIngestionService $ingestionService,
            ): WebhookHeartbeatAdapter => new WebhookHeartbeatAdapter(
                $deviceService,
                $ingestionService,
            ),

            EmailHeartbeatAdapter::class => static fn (): EmailHeartbeatAdapter => new EmailHeartbeatAdapter(),

            HeartbeatAdapterRegistry::class => static fn (
                SettingsService $settingsService,
                HealthchecksHeartbeatAdapter $healthchecksAdapter,
                UptimeKumaHeartbeatAdapter $uptimeKumaAdapter,
                CustomApiHeartbeatAdapter $customApiAdapter,
                WebhookHeartbeatAdapter $webhookAdapter,
                EmailHeartbeatAdapter $emailAdapter,
            ): HeartbeatAdapterRegistry => new HeartbeatAdapterRegistry(
                $settingsService,
                [$healthchecksAdapter, $uptimeKumaAdapter, $customApiAdapter, $webhookAdapter, $emailAdapter],
            ),

            ImapClientInterface::class => static fn (): ImapClientInterface => new NativeTlsImapClient(),

            ImapPollingService::class => static fn (
                ImapClientInterface $imapClient,
                SettingsService $settingsService,
                DeviceService $deviceService,
                HeartbeatIngestionService $ingestionService,
                AuditLogger $auditLogger,
                LoggerInterface $logger,
            ): ImapPollingService => new ImapPollingService(
                $imapClient,
                $settingsService,
                $deviceService,
                $ingestionService,
                $auditLogger,
                $logger,
            ),

            HeartbeatPingController::class => static fn (
                HeartbeatAdapterRegistry $adapterRegistry,
            ): HeartbeatPingController => new HeartbeatPingController($adapterRegistry),

            DnsResolverInterface::class => static fn (): DnsResolverInterface => new NativeDnsResolver(),

            HttpTransportInterface::class => static fn (): HttpTransportInterface => new CurlHttpTransport(),

            SafeHttpClient::class => static fn (
                DnsResolverInterface $dnsResolver,
                HttpTransportInterface $transport,
                LoggerInterface $logger,
            ): SafeHttpClient => new SafeHttpClient($dnsResolver, $transport, $logger),

            SafeHttpClientInterface::class => static fn (SafeHttpClient $client): SafeHttpClientInterface => $client,

            CryptoService::class => static fn (BootstrapConfig $cfg): CryptoService => CryptoService::fromBootstrapConfig($cfg),

            EntityManagerInterface::class => static fn (BootstrapConfig $cfg): EntityManagerInterface => EntityManagerFactory::create($cfg),

            Connection::class => static fn (EntityManagerInterface $em): Connection => $em->getConnection(),

            TokenGenerator::class => static fn (): TokenGenerator => new TokenGenerator(),

            PasswordService::class => static fn (BootstrapConfig $cfg): PasswordService => new PasswordService(
                commonPasswordsFile: $cfg->rootPath . '/resources/data/common-passwords.txt',
            ),

            LoggerInterface::class => static function (BootstrapConfig $cfg): LoggerInterface {
                $logger = new Logger('heartbeat');
                $logger->setTimezone(new \DateTimeZone('UTC'));

                if ($cfg->environment === 'test') {
                    $logger->pushHandler(new TestHandler(Level::Debug));

                    return $logger;
                }

                if (!is_dir($cfg->logsPath)) {
                    mkdir($cfg->logsPath, 0750, true);
                }

                $handler = new RotatingFileHandler(
                    $cfg->logsPath . '/app.log',
                    30,
                    $cfg->debug ? Level::Debug : Level::Info,
                );
                $handler->setFormatter(new JsonFormatter());
                $logger->pushHandler($handler);

                return $logger;
            },

            Translator::class => static fn (BootstrapConfig $cfg): Translator => new Translator(
                $cfg->rootPath . '/resources/lang',
                'de',
            ),

            SvgIconRegistry::class => static fn (): SvgIconRegistry => new SvgIconRegistry(),

            SvgMetricChartBuilder::class => static fn (): SvgMetricChartBuilder => new SvgMetricChartBuilder(),

            AppTwigExtension::class => static fn (
                Translator $translator,
                SvgIconRegistry $iconRegistry,
                BootstrapConfig $cfg,
            ): AppTwigExtension => new AppTwigExtension(
                $translator,
                $iconRegistry,
                $cfg->rootPath . '/public/assets',
            ),

            TwigEnvironment::class => static function (
                BootstrapConfig $cfg,
                AppTwigExtension $appTwigExtension,
            ): TwigEnvironment {
                if (!is_dir($cfg->templatesPath)) {
                    mkdir($cfg->templatesPath, 0755, true);
                }

                $loader = new FilesystemLoader($cfg->templatesPath);

                $cache = false;
                if ($cfg->isProduction()) {
                    $twigCacheDir = $cfg->cachePath . '/twig';
                    if (!is_dir($twigCacheDir)) {
                        mkdir($twigCacheDir, 0750, true);
                    }
                    $cache = $twigCacheDir;
                }

                $twig = new TwigEnvironment($loader, [
                    'cache' => $cache,
                    'debug' => $cfg->debug,
                    'autoescape' => 'html',
                    'strict_variables' => true,
                ]);
                $twig->addExtension($appTwigExtension);

                return $twig;
            },
        ]);

        return $builder->build();
    }
}
