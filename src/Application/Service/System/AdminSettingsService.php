<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\NotificationDeliveryException;
use App\Adapter\Notification\NotificationStatusStyle;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Background\WatchdogService;
use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Cron\CronRunnerService;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SystemMailRenderer;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;

/**
 * Verwaltet administrative Systemeinstellungen inkl. Secret-Maskierung, Validierung,
 * Verbindungstests (SMTP/IMAP/Watchdog) und Cron-Token-Rotation (T6.5, ASVS V7.5.1, V8.2.1, V13.3.1).
 */
final readonly class AdminSettingsService
{
    public const int APP_NAME_MIN_LEN = 2;
    public const int APP_NAME_MAX_LEN = 80;
    public const int SESSION_IDLE_MIN_MINUTES = 5;
    public const int SESSION_IDLE_MAX_MINUTES = 120;
    public const int SESSION_ABSOLUTE_MIN_HOURS = 1;
    public const int SESSION_ABSOLUTE_MAX_HOURS = 24;
    public const int SESSION_MAX_CONCURRENT_MIN = 1;
    public const int SESSION_MAX_CONCURRENT_MAX = 20;
    public const int PING_RATE_LIMIT_MIN = 5;
    public const int PING_RATE_LIMIT_MAX = 300;
    public const int PING_BODY_BYTES_MIN = 1024;
    public const int PING_BODY_BYTES_MAX = 65536;
    public const int IMAP_POLL_MIN_MINUTES = 1;
    public const int IMAP_POLL_MAX_MINUTES = 60;
    public const int WATCHDOG_INTERVAL_MIN_MINUTES = 1;
    public const int WATCHDOG_INTERVAL_MAX_MINUTES = 1440;
    public const int RETENTION_MIN_DAYS = 7;
    public const int RETENTION_AUDIT_MIN_DAYS = 30;
    public const int RETENTION_MAX_DAYS = 3650;

    public function __construct(
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private EmailNotificationAdapter $emailAdapter,
        private ImapPollingService $imapPollingService,
        private WatchdogService $watchdogService,
        private CronRunnerService $cronRunnerService,
        private CronLockService $cronLockService,
        private BootstrapConfig $config,
        private AuditLogger $auditLogger,
        private ?SystemMailRenderer $mailRenderer = null,
        private ?SystemTimestampFormatter $timestampFormatter = null,
    ) {
    }

    /**
     * Liefert alle Systemeinstellungen mit strikt maskierten Secrets (niemals Klartext-Passwörter oder Watchdog-URL!).
     *
     * @return array<string, mixed>
     */
    public function getMaskedSnapshot(User $actor, ?string $ipAddress = null): array
    {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.view', $ipAddress);

        $smtpPassword = $this->settingsService->get(SettingsService::KEY_SMTP_PASSWORD);
        $imapPassword = $this->settingsService->get(SettingsService::KEY_IMAP_PASSWORD);
        $watchdogUrl = $this->settingsService->get(SettingsService::KEY_WATCHDOG_URL);
        $cronTokenHash = trim($this->settingsService->get(SettingsService::KEY_CRON_TOKEN_HASH) ?? '');
        $cronStatus = $this->cronLockService->getStatus();

        $pingScheme = $this->config->requireHttps ? 'https' : 'http';
        $cronEndpointUrl = $pingScheme . '://' . $this->config->pingHost . '/cron/run';

        return [
            'app_name' => $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring',
            'app_timezone' => $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna',
            'session_idle_timeout_minutes' => $this->settingsService->getInt(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES, 30),
            'session_absolute_timeout_hours' => $this->settingsService->getInt(SettingsService::KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS, 12),
            'session_max_concurrent' => $this->settingsService->getInt(SettingsService::KEY_SESSION_MAX_CONCURRENT, 5),
            'security_hibp_enabled' => $this->settingsService->getBool(SettingsService::KEY_SECURITY_HIBP_ENABLED, false),
            'security_ping_rate_limit' => $this->settingsService->getInt(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, 30),
            'security_max_ping_body_bytes' => $this->settingsService->getInt(SettingsService::KEY_SECURITY_MAX_PING_BODY_BYTES, 10240),

            'endpoint_healthchecks' => $this->settingsService->getBool(SettingsService::KEY_ENDPOINT_HEALTHCHECKS, true),
            'endpoint_uptime_kuma' => $this->settingsService->getBool(SettingsService::KEY_ENDPOINT_UPTIME_KUMA, true),
            'endpoint_custom_api' => $this->settingsService->getBool(SettingsService::KEY_ENDPOINT_CUSTOM_API, true),
            'endpoint_webhook' => $this->settingsService->getBool(SettingsService::KEY_ENDPOINT_WEBHOOK, true),
            'endpoint_email_imap' => $this->settingsService->getBool(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, false),

            'smtp_host' => $this->settingsService->get(SettingsService::KEY_SMTP_HOST, '') ?? '',
            'smtp_port' => $this->settingsService->getInt(SettingsService::KEY_SMTP_PORT, SmtpConfig::DEFAULT_PORT),
            'smtp_encryption' => $this->settingsService->get(SettingsService::KEY_SMTP_ENCRYPTION, SmtpConfig::ENCRYPTION_TLS) ?? SmtpConfig::ENCRYPTION_TLS,
            'smtp_username' => $this->settingsService->get(SettingsService::KEY_SMTP_USERNAME, '') ?? '',
            'smtp_from_email' => $this->settingsService->get(SettingsService::KEY_SMTP_FROM_EMAIL, '') ?? '',
            'smtp_from_name' => $this->settingsService->get(SettingsService::KEY_SMTP_FROM_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring',
            'has_smtp_password' => $smtpPassword !== null && $smtpPassword !== '',

            'imap_host' => $this->settingsService->get(SettingsService::KEY_IMAP_HOST, '') ?? '',
            'imap_port' => $this->settingsService->getInt(SettingsService::KEY_IMAP_PORT, ImapConnectionConfig::DEFAULT_PORT),
            'imap_encryption' => $this->settingsService->get(SettingsService::KEY_IMAP_ENCRYPTION, ImapConnectionConfig::ENCRYPTION_SSL) ?? ImapConnectionConfig::ENCRYPTION_SSL,
            'imap_username' => $this->settingsService->get(SettingsService::KEY_IMAP_USERNAME, '') ?? '',
            'imap_folder' => $this->settingsService->get(SettingsService::KEY_IMAP_FOLDER, 'INBOX') ?? 'INBOX',
            'imap_poll_interval_minutes' => $this->settingsService->getInt(SettingsService::KEY_IMAP_POLL_INTERVAL_MINUTES, 2),
            'imap_last_poll_at' => $this->settingsService->get(SettingsService::KEY_IMAP_LAST_POLL_AT),
            'has_imap_password' => $imapPassword !== null && $imapPassword !== '',

            'has_cron_token' => strlen($cronTokenHash) === 64 && ctype_xdigit($cronTokenHash),
            'cron_endpoint_url' => $cronEndpointUrl,
            'cron_last_run_at' => $cronStatus->lastRunAt,
            'cron_last_status' => $cronStatus->lastStatus,
            'cron_is_healthy' => $cronStatus->isHealthy,

            'watchdog_enabled' => $this->settingsService->getBool(SettingsService::KEY_WATCHDOG_ENABLED, false),
            'watchdog_interval_minutes' => $this->settingsService->getInt(SettingsService::KEY_WATCHDOG_INTERVAL_MINUTES, 5),
            'watchdog_last_ping_at' => $this->settingsService->get(SettingsService::KEY_WATCHDOG_LAST_PING_AT),
            'has_watchdog_url' => $watchdogUrl !== null && trim($watchdogUrl) !== '',
            'watchdog_host_hint' => $this->extractSafeHostHint($watchdogUrl),

            'digest_enabled' => $this->settingsService->getBool(SettingsService::KEY_DIGEST_ENABLED, false),
            'digest_send_time' => $this->settingsService->get(SettingsService::KEY_DIGEST_SEND_TIME, '08:00') ?? '08:00',
            'digest_timezone' => $this->settingsService->get(SettingsService::KEY_DIGEST_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna',
            'digest_last_sent_date' => $this->settingsService->get(SettingsService::KEY_DIGEST_LAST_SENT_DATE),

            'retention_pings_days' => $this->settingsService->getInt(SettingsService::KEY_RETENTION_PINGS_DAYS, 90),
            'retention_metrics_days' => $this->settingsService->getInt(SettingsService::KEY_RETENTION_METRICS_DAYS, 90),
            'retention_notification_logs_days' => $this->settingsService->getInt(SettingsService::KEY_RETENTION_NOTIFICATION_LOGS_DAYS, 90),
            'retention_audit_logs_days' => $this->settingsService->getInt(SettingsService::KEY_RETENTION_AUDIT_LOGS_DAYS, 365),
            'retention_last_run_date' => $this->settingsService->get(SettingsService::KEY_RETENTION_LAST_RUN_DATE),
        ];
    }

    /**
     * Validiert und speichert alle administrativen Systemeinstellungen atomar (Secrets automatisch AEAD-verschlüsselt).
     *
     * @param array<string, mixed> $input
     *
     * @throws AdminSettingsValidationException
     */
    public function save(
        User $actor,
        array $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.save', $ipAddress);

        $errors = [];
        $validTimezones = DateTimeZone::listIdentifiers();

        // 1. Allgemein & Sicherheit
        $appName = trim($this->readString($input, 'app_name'));
        if (preg_match('/[\x00-\x1F\x7F]/', $appName) === 1) {
            $errors[] = 'Der Anwendungsname darf keine Steuerzeichen enthalten.';
        } elseif (mb_strlen($appName, 'UTF-8') < self::APP_NAME_MIN_LEN || mb_strlen($appName, 'UTF-8') > self::APP_NAME_MAX_LEN) {
            $errors[] = sprintf('Der Anwendungsname muss zwischen %d und %d Zeichen lang sein.', self::APP_NAME_MIN_LEN, self::APP_NAME_MAX_LEN);
        }

        $appTimezone = trim($this->readString($input, 'app_timezone'));
        if (!in_array($appTimezone, $validTimezones, true)) {
            $errors[] = 'Bitte eine gültige Standard-Zeitzone (IANA) auswählen.';
        }

        $idleTimeout = $this->parseIntRange(
            $input['session_idle_timeout_minutes'] ?? null,
            self::SESSION_IDLE_MIN_MINUTES,
            self::SESSION_IDLE_MAX_MINUTES,
            'Session-Inaktivitäts-Timeout (Minuten)',
            $errors,
        );
        $absTimeout = $this->parseIntRange(
            $input['session_absolute_timeout_hours'] ?? null,
            self::SESSION_ABSOLUTE_MIN_HOURS,
            self::SESSION_ABSOLUTE_MAX_HOURS,
            'Maximale Session-Laufzeit (Stunden)',
            $errors,
        );
        $maxConcurrent = $this->parseIntRange(
            $input['session_max_concurrent'] ?? null,
            self::SESSION_MAX_CONCURRENT_MIN,
            self::SESSION_MAX_CONCURRENT_MAX,
            'Maximale parallele Sessions pro Benutzer',
            $errors,
        );
        $pingRateLimit = $this->parseIntRange(
            $input['security_ping_rate_limit'] ?? null,
            self::PING_RATE_LIMIT_MIN,
            self::PING_RATE_LIMIT_MAX,
            'Ping-Rate-Limit pro Minute und Gerät',
            $errors,
        );
        $maxPingBodyBytes = $this->parseIntRange(
            $input['security_max_ping_body_bytes'] ?? null,
            self::PING_BODY_BYTES_MIN,
            self::PING_BODY_BYTES_MAX,
            'Maximale Ping-Body-Größe (Bytes)',
            $errors,
        );
        $hibpEnabled = $this->toBool($input['security_hibp_enabled'] ?? false);

        // 2. Endpunkt-Toggles
        $epHealthchecks = $this->toBool($input['endpoint_healthchecks'] ?? false);
        $epUptimeKuma = $this->toBool($input['endpoint_uptime_kuma'] ?? false);
        $epCustomApi = $this->toBool($input['endpoint_custom_api'] ?? false);
        $epWebhook = $this->toBool($input['endpoint_webhook'] ?? false);
        $epEmailImap = $this->toBool($input['endpoint_email_imap'] ?? false);

        // 3. SMTP-Konfiguration (TLS/SSL-Zwang, Secret-Erhalt bei leerem Passwortfeld)
        $smtpHost = trim($this->readString($input, 'smtp_host'));
        $smtpPort = $this->parseIntRange($input['smtp_port'] ?? SmtpConfig::DEFAULT_PORT, 1, 65535, 'SMTP-Port', $errors);
        $smtpEncryption = strtolower(trim($this->readString($input, 'smtp_encryption', SmtpConfig::ENCRYPTION_TLS)));
        $smtpUsername = trim($this->readString($input, 'smtp_username'));
        $smtpFromEmail = strtolower(trim($this->readString($input, 'smtp_from_email')));
        $smtpFromName = trim($this->readString($input, 'smtp_from_name'));
        $smtpPasswordInput = $this->readString($input, 'smtp_password');
        $clearSmtpPassword = $this->toBool($input['clear_smtp_password'] ?? false);

        $existingSmtpPassword = $this->settingsService->get(SettingsService::KEY_SMTP_PASSWORD);
        $effectiveSmtpPassword = $clearSmtpPassword
            ? null
            : ($smtpPasswordInput !== '' ? $smtpPasswordInput : $existingSmtpPassword);

        if ($smtpHost !== '' || $smtpFromEmail !== '') {
            try {
                new SmtpConfig(
                    host: $smtpHost,
                    port: $smtpPort ?? SmtpConfig::DEFAULT_PORT,
                    encryption: $smtpEncryption,
                    username: $smtpUsername !== '' ? $smtpUsername : null,
                    password: $effectiveSmtpPassword,
                    fromEmail: $smtpFromEmail,
                    fromName: $smtpFromName !== '' ? $smtpFromName : $appName,
                );
            } catch (InvalidArgumentException $exception) {
                $errors[] = 'SMTP: ' . $exception->getMessage();
            }
        } elseif ($smtpEncryption !== SmtpConfig::ENCRYPTION_TLS && $smtpEncryption !== SmtpConfig::ENCRYPTION_SSL) {
            $errors[] = 'SMTP erfordert eine verschlüsselte Verbindung (tls oder ssl).';
        }

        // 4. IMAP-Konfiguration (TLS/SSL-Zwang, Secret-Erhalt bei leerem Passwortfeld)
        $imapHost = trim($this->readString($input, 'imap_host'));
        $imapPort = $this->parseIntRange($input['imap_port'] ?? ImapConnectionConfig::DEFAULT_PORT, 1, 65535, 'IMAP-Port', $errors);
        $imapEncryption = strtolower(trim($this->readString($input, 'imap_encryption', ImapConnectionConfig::ENCRYPTION_SSL)));
        $imapUsername = trim($this->readString($input, 'imap_username'));
        $imapFolder = trim($this->readString($input, 'imap_folder', 'INBOX'));
        $imapPollInterval = $this->parseIntRange(
            $input['imap_poll_interval_minutes'] ?? 2,
            self::IMAP_POLL_MIN_MINUTES,
            self::IMAP_POLL_MAX_MINUTES,
            'IMAP-Abrufintervall (Minuten)',
            $errors,
        );
        $imapPasswordInput = $this->readString($input, 'imap_password');
        $clearImapPassword = $this->toBool($input['clear_imap_password'] ?? false);

        $existingImapPassword = $this->settingsService->get(SettingsService::KEY_IMAP_PASSWORD);
        $effectiveImapPassword = $clearImapPassword
            ? null
            : ($imapPasswordInput !== '' ? $imapPasswordInput : $existingImapPassword);

        if ($imapHost !== '' || $imapUsername !== '' || $epEmailImap) {
            try {
                new ImapConnectionConfig(
                    host: $imapHost,
                    port: $imapPort ?? ImapConnectionConfig::DEFAULT_PORT,
                    encryption: $imapEncryption,
                    username: $imapUsername,
                    password: $effectiveImapPassword ?? '',
                    folder: $imapFolder !== '' ? $imapFolder : 'INBOX',
                );
            } catch (InvalidArgumentException $exception) {
                $errors[] = 'IMAP: ' . $exception->getMessage();
            }
        } elseif ($imapEncryption !== ImapConnectionConfig::ENCRYPTION_SSL && $imapEncryption !== ImapConnectionConfig::ENCRYPTION_TLS) {
            $errors[] = 'IMAP erfordert eine verschlüsselte Verbindung (ssl oder tls).';
        }

        // 5. Outbound-Watchdog (HTTPS-only, verschlüsselte URL)
        $watchdogEnabled = $this->toBool($input['watchdog_enabled'] ?? false);
        $watchdogUrlInput = trim($this->readString($input, 'watchdog_url'));
        $clearWatchdogUrl = $this->toBool($input['clear_watchdog_url'] ?? false);
        $watchdogInterval = $this->parseIntRange(
            $input['watchdog_interval_minutes'] ?? 5,
            self::WATCHDOG_INTERVAL_MIN_MINUTES,
            self::WATCHDOG_INTERVAL_MAX_MINUTES,
            'Watchdog-Intervall (Minuten)',
            $errors,
        );

        $existingWatchdogUrl = $this->settingsService->get(SettingsService::KEY_WATCHDOG_URL);
        $effectiveWatchdogUrl = $clearWatchdogUrl
            ? null
            : ($watchdogUrlInput !== '' ? $watchdogUrlInput : $existingWatchdogUrl);

        if ($watchdogUrlInput !== '') {
            if (strlen($watchdogUrlInput) > 2048 || !NotificationStatusStyle::isSafeHttpsUrl($watchdogUrlInput)) {
                $errors[] = 'Die Watchdog-URL muss eine gültige HTTPS-URL ohne eingebettete Zugangsdaten sein.';
            }
        }
        if ($watchdogEnabled && ($effectiveWatchdogUrl === null || trim($effectiveWatchdogUrl) === '')) {
            $errors[] = 'Für einen aktivierten Outbound-Watchdog muss eine HTTPS-Ziel-URL hinterlegt sein.';
        }

        // 6. Täglicher Kurzbericht (Daily Digest)
        $digestEnabled = $this->toBool($input['digest_enabled'] ?? false);
        $digestSendTime = trim($this->readString($input, 'digest_send_time', '08:00'));
        $digestTimezone = trim($this->readString($input, 'digest_timezone', $appTimezone));

        if (preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $digestSendTime) !== 1) {
            $errors[] = 'Versandzeit des Tagesberichts muss im Format HH:MM (00:00–23:59) angegeben werden.';
        }
        if (!in_array($digestTimezone, $validTimezones, true)) {
            $errors[] = 'Bitte eine gültige Zeitzone (IANA) für den Tagesbericht auswählen.';
        }

        // 7. Aufbewahrungsfristen (Data Retention)
        $retentionPings = $this->parseIntRange(
            $input['retention_pings_days'] ?? 90,
            self::RETENTION_MIN_DAYS,
            self::RETENTION_MAX_DAYS,
            'Aufbewahrung Ping-Historie (Tage)',
            $errors,
        );
        $retentionMetrics = $this->parseIntRange(
            $input['retention_metrics_days'] ?? 90,
            self::RETENTION_MIN_DAYS,
            self::RETENTION_MAX_DAYS,
            'Aufbewahrung Metriken (Tage)',
            $errors,
        );
        $retentionNotificationLogs = $this->parseIntRange(
            $input['retention_notification_logs_days'] ?? 90,
            self::RETENTION_MIN_DAYS,
            self::RETENTION_MAX_DAYS,
            'Aufbewahrung Benachrichtigungs-Logs (Tage)',
            $errors,
        );
        $retentionAuditLogs = $this->parseIntRange(
            $input['retention_audit_logs_days'] ?? 365,
            self::RETENTION_AUDIT_MIN_DAYS,
            self::RETENTION_MAX_DAYS,
            'Aufbewahrung Audit-Log (Tage)',
            $errors,
        );

        if ($errors !== []) {
            throw new AdminSettingsValidationException($errors);
        }

        /** @var array<string, string|null> $toPersist */
        $toPersist = [
            SettingsService::KEY_APP_NAME => $appName,
            SettingsService::KEY_APP_TIMEZONE => $appTimezone,
            SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES => (string) ($idleTimeout ?? 30),
            SettingsService::KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS => (string) ($absTimeout ?? 12),
            SettingsService::KEY_SESSION_MAX_CONCURRENT => (string) ($maxConcurrent ?? 5),
            SettingsService::KEY_SECURITY_HIBP_ENABLED => $hibpEnabled ? '1' : '0',
            SettingsService::KEY_SECURITY_PING_RATE_LIMIT => (string) ($pingRateLimit ?? 30),
            SettingsService::KEY_SECURITY_MAX_PING_BODY_BYTES => (string) ($maxPingBodyBytes ?? 10240),

            SettingsService::KEY_ENDPOINT_HEALTHCHECKS => $epHealthchecks ? '1' : '0',
            SettingsService::KEY_ENDPOINT_UPTIME_KUMA => $epUptimeKuma ? '1' : '0',
            SettingsService::KEY_ENDPOINT_CUSTOM_API => $epCustomApi ? '1' : '0',
            SettingsService::KEY_ENDPOINT_WEBHOOK => $epWebhook ? '1' : '0',
            SettingsService::KEY_ENDPOINT_EMAIL_IMAP => $epEmailImap ? '1' : '0',

            SettingsService::KEY_SMTP_HOST => $smtpHost !== '' ? $smtpHost : null,
            SettingsService::KEY_SMTP_PORT => (string) ($smtpPort ?? SmtpConfig::DEFAULT_PORT),
            SettingsService::KEY_SMTP_ENCRYPTION => $smtpEncryption,
            SettingsService::KEY_SMTP_USERNAME => $smtpUsername !== '' ? $smtpUsername : null,
            SettingsService::KEY_SMTP_FROM_EMAIL => $smtpFromEmail !== '' ? $smtpFromEmail : null,
            SettingsService::KEY_SMTP_FROM_NAME => $smtpFromName !== '' ? $smtpFromName : $appName,

            SettingsService::KEY_IMAP_HOST => $imapHost !== '' ? $imapHost : null,
            SettingsService::KEY_IMAP_PORT => (string) ($imapPort ?? ImapConnectionConfig::DEFAULT_PORT),
            SettingsService::KEY_IMAP_ENCRYPTION => $imapEncryption,
            SettingsService::KEY_IMAP_USERNAME => $imapUsername !== '' ? $imapUsername : null,
            SettingsService::KEY_IMAP_FOLDER => $imapFolder !== '' ? $imapFolder : 'INBOX',
            SettingsService::KEY_IMAP_POLL_INTERVAL_MINUTES => (string) ($imapPollInterval ?? 2),

            SettingsService::KEY_WATCHDOG_ENABLED => $watchdogEnabled ? '1' : '0',
            SettingsService::KEY_WATCHDOG_INTERVAL_MINUTES => (string) ($watchdogInterval ?? 5),

            SettingsService::KEY_DIGEST_ENABLED => $digestEnabled ? '1' : '0',
            SettingsService::KEY_DIGEST_SEND_TIME => $digestSendTime,
            SettingsService::KEY_DIGEST_TIMEZONE => $digestTimezone,

            SettingsService::KEY_RETENTION_PINGS_DAYS => (string) ($retentionPings ?? 90),
            SettingsService::KEY_RETENTION_METRICS_DAYS => (string) ($retentionMetrics ?? 90),
            SettingsService::KEY_RETENTION_NOTIFICATION_LOGS_DAYS => (string) ($retentionNotificationLogs ?? 90),
            SettingsService::KEY_RETENTION_AUDIT_LOGS_DAYS => (string) ($retentionAuditLogs ?? 365),
        ];

        // Verschlüsselte Secrets nur dann überschreiben, wenn ein neuer Wert angegeben oder explizit geleert wurde
        $secretChanges = [];
        if ($clearSmtpPassword) {
            $toPersist[SettingsService::KEY_SMTP_PASSWORD] = null;
            $secretChanges[] = 'smtp.password:cleared';
        } elseif ($smtpPasswordInput !== '') {
            $toPersist[SettingsService::KEY_SMTP_PASSWORD] = $smtpPasswordInput;
            $secretChanges[] = 'smtp.password:updated';
        }

        if ($clearImapPassword) {
            $toPersist[SettingsService::KEY_IMAP_PASSWORD] = null;
            $secretChanges[] = 'imap.password:cleared';
        } elseif ($imapPasswordInput !== '') {
            $toPersist[SettingsService::KEY_IMAP_PASSWORD] = $imapPasswordInput;
            $secretChanges[] = 'imap.password:updated';
        }

        if ($clearWatchdogUrl) {
            $toPersist[SettingsService::KEY_WATCHDOG_URL] = null;
            $secretChanges[] = 'watchdog.url:cleared';
        } elseif ($watchdogUrlInput !== '') {
            $toPersist[SettingsService::KEY_WATCHDOG_URL] = $watchdogUrlInput;
            $secretChanges[] = 'watchdog.url:updated';
        }

        $this->settingsService->setMany($toPersist);

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        // Niemals Secret-Klartexte im Audit-Log protokollieren (ASVS V16.2.5)
        $this->auditLogger->log(
            eventType: 'admin.settings.updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'app_settings',
            targetId: 'system',
            details: [
                'endpoints' => [
                    'healthchecks' => $epHealthchecks,
                    'uptime_kuma' => $epUptimeKuma,
                    'custom_api' => $epCustomApi,
                    'webhook' => $epWebhook,
                    'email_imap' => $epEmailImap,
                ],
                'watchdog_enabled' => $watchdogEnabled,
                'digest_enabled' => $digestEnabled,
                'secret_changes' => $secretChanges,
            ],
            occurredAt: $utcNow,
        );
    }

    /**
     * Sendet eine SMTP-Test-E-Mail an die E-Mail-Adresse des aktuellen Administrators.
     *
     * @return array{ok: bool, message: string}
     */
    public function testSmtp(User $actor, string $ipAddress): array
    {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.test_smtp', $ipAddress);

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $utcNow = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $timestampFormatter = $this->timestampFormatter ?? new SystemTimestampFormatter($this->settingsService);
        $mailRenderer = $this->mailRenderer ?? SystemMailRenderer::createDefault();

        try {
            $rendered = $mailRenderer->renderSmtpTest(
                appName: $appName,
                timestamp: $timestampFormatter->format($utcNow),
                recipientEmail: $actor->getEmail(),
            );
            $this->emailAdapter->sendHtmlEmail(
                toEmail: $actor->getEmail(),
                subject: sprintf('[TEST] %s – SMTP-Verbindungstest', $appName),
                rendered: $rendered,
            );
            $result = [
                'ok' => true,
                'message' => sprintf('Test-E-Mail wurde erfolgreich an %s versendet.', $actor->getEmail()),
            ];
        } catch (NotificationDeliveryException $exception) {
            $result = [
                'ok' => false,
                'message' => $exception->getMessage(),
            ];
        }

        $this->auditLogger->log(
            eventType: 'admin.settings.smtp_tested',
            severity: $result['ok'] ? AuditSeverity::Info : AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'smtp',
            targetId: null,
            details: ['ok' => $result['ok']],
            occurredAt: $utcNow,
        );

        return $result;
    }

    /**
     * Testet die gespeicherte IMAP-Konfiguration ohne Nachrichten zu verändern.
     *
     * @return array{ok: bool, message: string}
     */
    public function testImap(User $actor, string $ipAddress): array
    {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.test_imap', $ipAddress);

        $utcNow = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $host = trim($this->settingsService->get(SettingsService::KEY_IMAP_HOST) ?? '');
        $username = trim($this->settingsService->get(SettingsService::KEY_IMAP_USERNAME) ?? '');
        $password = $this->settingsService->get(SettingsService::KEY_IMAP_PASSWORD) ?? '';

        if ($host === '' || $username === '' || $password === '') {
            return [
                'ok' => false,
                'message' => 'IMAP-Zugangsdaten (Host, Benutzername, Passwort) sind noch nicht vollständig gespeichert.',
            ];
        }

        $port = $this->settingsService->getInt(SettingsService::KEY_IMAP_PORT, ImapConnectionConfig::DEFAULT_PORT);
        $encryption = $this->settingsService->get(SettingsService::KEY_IMAP_ENCRYPTION, ImapConnectionConfig::ENCRYPTION_SSL) ?? ImapConnectionConfig::ENCRYPTION_SSL;
        $folder = $this->settingsService->get(SettingsService::KEY_IMAP_FOLDER, 'INBOX') ?? 'INBOX';

        try {
            $config = new ImapConnectionConfig(
                host: $host,
                port: $port,
                encryption: $encryption,
                username: $username,
                password: $password,
                folder: $folder,
            );
            $check = $this->imapPollingService->testConnection($config);
            $result = $check['ok']
                ? ['ok' => true, 'message' => sprintf('TLS-IMAP-Verbindung zu %s (%s) erfolgreich geprüft.', $config->host, $config->folder)]
                : ['ok' => false, 'message' => $check['error'] ?? 'IMAP-Verbindungstest fehlgeschlagen.'];
        } catch (InvalidArgumentException $exception) {
            $result = ['ok' => false, 'message' => $exception->getMessage()];
        }

        $this->auditLogger->log(
            eventType: 'admin.settings.imap_tested',
            severity: $result['ok'] ? AuditSeverity::Info : AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'imap',
            targetId: null,
            details: ['ok' => $result['ok']],
            occurredAt: $utcNow,
        );

        return $result;
    }

    /**
     * Sendet einen einmaligen Test-Ping an die gespeicherte Outbound-Watchdog-URL.
     *
     * @return array{ok: bool, message: string}
     */
    public function testWatchdog(User $actor, string $ipAddress): array
    {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.test_watchdog', $ipAddress);

        $utcNow = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $url = trim($this->settingsService->get(SettingsService::KEY_WATCHDOG_URL) ?? '');
        if ($url === '') {
            return [
                'ok' => false,
                'message' => 'Es ist noch keine Outbound-Watchdog-URL gespeichert.',
            ];
        }

        $pingResult = $this->watchdogService->testUrl($url);
        $result = $pingResult->succeeded
            ? [
                'ok' => true,
                'message' => sprintf(
                    'Watchdog-Test-Ping erfolgreich zugestellt (HTTP %d).',
                    $pingResult->statusCode ?? 200,
                ),
            ]
            : [
                'ok' => false,
                'message' => $pingResult->errorMessage ?? 'Watchdog-Test-Ping fehlgeschlagen.',
            ];

        $this->auditLogger->log(
            eventType: 'admin.settings.watchdog_tested',
            severity: $result['ok'] ? AuditSeverity::Info : AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'watchdog',
            targetId: null,
            details: [
                'ok' => $result['ok'],
                'status_code' => $pingResult->statusCode,
            ],
            occurredAt: $utcNow,
        );

        return $result;
    }

    /**
     * Rotiert den Cron-Bearer-Token und gibt den neuen Klartext-Token einmalig zurück.
     */
    public function rotateCronToken(User $actor, string $ipAddress): string
    {
        $this->authorizationService->assertAdmin($actor, 'admin.settings.rotate_cron_token', $ipAddress);

        $actorId = $actor->getId();
        if ($actorId === null) {
            throw new InvalidArgumentException('Administrator muss persistiert sein.');
        }

        return $this->cronRunnerService->rotateCronToken($actorId, $ipAddress);
    }

    private function extractSafeHostHint(?string $url): ?string
    {
        if ($url === null || trim($url) === '') {
            return null;
        }

        $parsed = parse_url(trim($url));
        if (!is_array($parsed) || !isset($parsed['host']) || trim($parsed['host']) === '') {
            return null;
        }

        return strtolower(trim($parsed['host']));
    }

    /**
     * @param array<string, mixed> $input
     */
    private function readString(array $input, string $key, string $default = ''): string
    {
        $raw = $input[$key] ?? null;

        return is_string($raw) ? $raw : $default;
    }

    /**
     * @param list<string> $errors
     */
    private function parseIntRange(mixed $raw, int $min, int $max, string $label, array &$errors): ?int
    {
        if (is_int($raw)) {
            $value = $raw;
        } elseif (is_string($raw) && preg_match('/^-?\d+$/', trim($raw)) === 1) {
            $value = (int) trim($raw);
        } else {
            $errors[] = sprintf('%s muss eine Ganzzahl zwischen %d und %d sein.', $label, $min, $max);

            return null;
        }

        if ($value < $min || $value > $max) {
            $errors[] = sprintf('%s muss zwischen %d und %d liegen.', $label, $min, $max);

            return null;
        }

        return $value;
    }

    private function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return $value === 1;
    }
}
