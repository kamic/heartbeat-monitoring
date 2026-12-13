<?php

declare(strict_types=1);

namespace App\Application\Service;

use App\Domain\Entity\AppSetting;
use App\Infrastructure\Crypto\CryptoService;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;

/**
 * Verwaltet sämtliche Anwendungseinstellungen in MySQL (`app_settings`, ADR-06).
 *
 * Sensible Werte (SMTP-/IMAP-Passwörter, Watchdog-URLs, API-Keys/Secrets) werden
 * automatisch über `CryptoService` (XChaCha20-Poly1305 mit kontextgebundener AAD)
 * verschlüsselt gespeichert und beim Auslesen transparent entschlüsselt (ASVS V13.3.1).
 */
final class SettingsService
{
    public const string KEY_APP_NAME = 'app.name';
    public const string KEY_APP_TIMEZONE = 'app.timezone';

    public const string KEY_ENDPOINT_HEALTHCHECKS = 'endpoint.healthchecks.enabled';
    public const string KEY_ENDPOINT_UPTIME_KUMA = 'endpoint.uptime_kuma.enabled';
    public const string KEY_ENDPOINT_CUSTOM_API = 'endpoint.custom_api.enabled';
    public const string KEY_ENDPOINT_WEBHOOK = 'endpoint.webhook.enabled';
    public const string KEY_ENDPOINT_EMAIL_IMAP = 'endpoint.email_imap.enabled';

    public const string KEY_SMTP_HOST = 'smtp.host';
    public const string KEY_SMTP_PORT = 'smtp.port';
    public const string KEY_SMTP_ENCRYPTION = 'smtp.encryption';
    public const string KEY_SMTP_USERNAME = 'smtp.username';
    public const string KEY_SMTP_PASSWORD = 'smtp.password';
    public const string KEY_SMTP_FROM_EMAIL = 'smtp.from_email';
    public const string KEY_SMTP_FROM_NAME = 'smtp.from_name';

    public const string KEY_IMAP_HOST = 'imap.host';
    public const string KEY_IMAP_PORT = 'imap.port';
    public const string KEY_IMAP_ENCRYPTION = 'imap.encryption';
    public const string KEY_IMAP_USERNAME = 'imap.username';
    public const string KEY_IMAP_PASSWORD = 'imap.password';
    public const string KEY_IMAP_FOLDER = 'imap.folder';
    public const string KEY_IMAP_POLL_INTERVAL_MINUTES = 'imap.poll_interval_minutes';
    public const string KEY_IMAP_LAST_POLL_AT = 'imap.last_poll_at';

    public const string KEY_CRON_TOKEN_HASH = 'cron.token_hash';

    public const string KEY_WATCHDOG_ENABLED = 'watchdog.enabled';
    public const string KEY_WATCHDOG_URL = 'watchdog.url';
    public const string KEY_WATCHDOG_INTERVAL_MINUTES = 'watchdog.interval_minutes';
    public const string KEY_WATCHDOG_LAST_PING_AT = 'watchdog.last_ping_at';

    public const string KEY_DIGEST_ENABLED = 'digest.enabled';
    public const string KEY_DIGEST_SEND_TIME = 'digest.send_time';
    public const string KEY_DIGEST_TIMEZONE = 'digest.timezone';
    public const string KEY_DIGEST_LAST_SENT_DATE = 'digest.last_sent_date';

    public const string KEY_RETENTION_PINGS_DAYS = 'retention.pings_days';
    public const string KEY_RETENTION_METRICS_DAYS = 'retention.metrics_days';
    public const string KEY_RETENTION_NOTIFICATION_LOGS_DAYS = 'retention.notification_logs_days';
    public const string KEY_RETENTION_AUDIT_LOGS_DAYS = 'retention.audit_logs_days';
    public const string KEY_RETENTION_LAST_RUN_DATE = 'retention.last_run_date';

    public const string KEY_SESSION_IDLE_TIMEOUT_MINUTES = 'session.idle_timeout_minutes';
    public const string KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS = 'session.absolute_timeout_hours';
    public const string KEY_SESSION_MAX_CONCURRENT = 'session.max_concurrent';

    public const string KEY_SECURITY_HIBP_ENABLED = 'security.hibp_enabled';
    public const string KEY_SECURITY_PING_RATE_LIMIT = 'security.ping_rate_limit_per_minute';
    public const string KEY_SECURITY_MAX_PING_BODY_BYTES = 'security.max_ping_body_bytes';

    public const string KEY_UPDATE_CHECK_ENABLED = 'update_check.enabled';
    public const string KEY_UPDATE_CHECK_NOTIFY_MINOR = 'update_check.notify_minor';
    public const string KEY_UPDATE_CHECK_NOTIFY_MAJOR = 'update_check.notify_major';
    public const string KEY_UPDATE_CHECK_CVE_REMINDER_DAYS = 'update_check.cve_reminder_days';
    public const string KEY_UPDATE_CHECK_LAST_CHECKED_AT = 'update_check.last_checked_at';

    public const string KEY_CLOUD_BACKUP_ENABLED = 'cloud_backup.enabled';
    public const string KEY_CLOUD_BACKUP_SCHEDULE = 'cloud_backup.schedule';
    public const string KEY_CLOUD_BACKUP_WEEKDAY = 'cloud_backup.weekday';
    public const string KEY_CLOUD_BACKUP_TIME = 'cloud_backup.time';
    public const string KEY_CLOUD_BACKUP_PASSPHRASE = 'cloud_backup.passphrase';
    public const string KEY_CLOUD_BACKUP_LAST_SCHEDULED_SLOT = 'cloud_backup.last_scheduled_slot';
    public const string KEY_CLOUD_BACKUP_NOTIFY_ON_FAILURE = 'cloud_backup.notify_on_failure';

    /**
     * Explizit als vertraulich eingestufte Einstellungs-Schlüssel (immer verschlüsselt).
     *
     * @var list<string>
     */
    private const array SENSITIVE_KEYS = [
        self::KEY_SMTP_PASSWORD,
        self::KEY_IMAP_PASSWORD,
        self::KEY_WATCHDOG_URL,
        self::KEY_CLOUD_BACKUP_PASSPHRASE,
    ];

    /**
     * Standardwerte für Erst-Setup und Fallbacks.
     *
     * @var array<string, string>
     */
    private const array DEFAULT_VALUES = [
        self::KEY_APP_NAME => 'Heartbeat Monitoring',
        self::KEY_APP_TIMEZONE => 'Europe/Vienna',
        self::KEY_ENDPOINT_HEALTHCHECKS => '1',
        self::KEY_ENDPOINT_UPTIME_KUMA => '1',
        self::KEY_ENDPOINT_CUSTOM_API => '1',
        self::KEY_ENDPOINT_WEBHOOK => '1',
        self::KEY_ENDPOINT_EMAIL_IMAP => '0',
        self::KEY_SMTP_PORT => '587',
        self::KEY_SMTP_ENCRYPTION => 'tls',
        self::KEY_IMAP_PORT => '993',
        self::KEY_IMAP_ENCRYPTION => 'ssl',
        self::KEY_IMAP_FOLDER => 'INBOX',
        self::KEY_IMAP_POLL_INTERVAL_MINUTES => '2',
        self::KEY_WATCHDOG_ENABLED => '0',
        self::KEY_WATCHDOG_INTERVAL_MINUTES => '5',
        self::KEY_DIGEST_ENABLED => '0',
        self::KEY_DIGEST_SEND_TIME => '08:00',
        self::KEY_DIGEST_TIMEZONE => 'Europe/Vienna',
        self::KEY_RETENTION_PINGS_DAYS => '90',
        self::KEY_RETENTION_METRICS_DAYS => '90',
        self::KEY_RETENTION_NOTIFICATION_LOGS_DAYS => '90',
        self::KEY_RETENTION_AUDIT_LOGS_DAYS => '365',
        self::KEY_SESSION_IDLE_TIMEOUT_MINUTES => '30',
        self::KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS => '12',
        self::KEY_SESSION_MAX_CONCURRENT => '5',
        self::KEY_SECURITY_HIBP_ENABLED => '0',
        self::KEY_SECURITY_PING_RATE_LIMIT => '30',
        self::KEY_SECURITY_MAX_PING_BODY_BYTES => '10240',
        self::KEY_UPDATE_CHECK_ENABLED => '1',
        self::KEY_UPDATE_CHECK_NOTIFY_MINOR => '1',
        self::KEY_UPDATE_CHECK_NOTIFY_MAJOR => '1',
        self::KEY_UPDATE_CHECK_CVE_REMINDER_DAYS => '7',
        self::KEY_CLOUD_BACKUP_ENABLED => '0',
        self::KEY_CLOUD_BACKUP_SCHEDULE => 'daily',
        self::KEY_CLOUD_BACKUP_WEEKDAY => '7',
        self::KEY_CLOUD_BACKUP_TIME => '03:00',
        self::KEY_CLOUD_BACKUP_NOTIFY_ON_FAILURE => '1',
    ];

    /**
     * Request-lokaler Cache entschlüsselter Werte.
     *
     * @var array<string, string|null>
     */
    private array $cache = [];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly CryptoService $crypto,
    ) {
    }

    /**
     * Liest einen Einstellungswert (entschlüsselt ihn bei Bedarf transparent).
     */
    public function get(string $key, ?string $default = null): ?string
    {
        $this->assertValidKey($key);

        if (array_key_exists($key, $this->cache)) {
            return $this->cache[$key] ?? $default;
        }

        $entity = $this->entityManager->find(AppSetting::class, $key);
        if (!$entity instanceof AppSetting) {
            return $default ?? (self::DEFAULT_VALUES[$key] ?? null);
        }

        $raw = $entity->getSettingValue();
        if ($raw === null) {
            $this->cache[$key] = null;

            return $default;
        }

        $value = $entity->isEncrypted()
            ? $this->crypto->decrypt($raw, $this->buildAad($key))
            : $raw;

        $this->cache[$key] = $value;

        return $value;
    }

    public function getBool(string $key, bool $default = false): bool
    {
        $value = $this->get($key);
        if ($value === null) {
            return $default;
        }

        return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
    }

    public function getInt(string $key, int $default = 0): int
    {
        $value = $this->get($key);
        if ($value === null || !is_numeric(trim($value))) {
            return $default;
        }

        return (int) trim($value);
    }

    /**
     * Speichert eine Einstellung; sensible Schlüssel werden automatisch verschlüsselt.
     */
    public function set(string $key, ?string $value, ?bool $encrypt = null): void
    {
        $this->assertValidKey($key);
        $this->persistSingle($key, $value, $encrypt);
        $this->entityManager->flush();
    }

    /**
     * Speichert mehrere Einstellungen atomar innerhalb einer Transaktion (ASVS V2.3.3).
     *
     * @param array<string, string|null> $values
     */
    public function setMany(array $values): void
    {
        if ($values === []) {
            return;
        }

        $this->entityManager->wrapInTransaction(function () use ($values): void {
            foreach ($values as $key => $value) {
                $this->assertValidKey($key);
                $this->persistSingle($key, $value, null);
            }
            $this->entityManager->flush();
        });
    }

    public function delete(string $key): void
    {
        $this->assertValidKey($key);

        $entity = $this->entityManager->find(AppSetting::class, $key);
        if ($entity instanceof AppSetting) {
            $this->entityManager->remove($entity);
            $this->entityManager->flush();
        }

        unset($this->cache[$key]);
    }

    /**
     * Initialisiert fehlende Standard-Einstellungen ohne bestehende Werte zu überschreiben.
     */
    public function seedDefaults(): void
    {
        $this->entityManager->wrapInTransaction(function (): void {
            $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
            foreach (self::DEFAULT_VALUES as $key => $defaultValue) {
                $existing = $this->entityManager->find(AppSetting::class, $key);
                if (!$existing instanceof AppSetting) {
                    $this->entityManager->persist(new AppSetting($key, $defaultValue, false, $now));
                }
            }
            $this->entityManager->flush();
        });

        $this->clearCache();
    }

    /**
     * Gibt alle gespeicherten Einstellungen im entschlüsselten Klartext zurück (z. B. für Backup-Export).
     *
     * @return array<string, array{value: string|null, is_encrypted: bool}>
     */
    public function exportAll(): array
    {
        /** @var list<AppSetting> $entities */
        $entities = $this->entityManager->getRepository(AppSetting::class)->findBy([], ['settingKey' => 'ASC']);
        $result = [];

        foreach ($entities as $entity) {
            $key = $entity->getSettingKey();
            $raw = $entity->getSettingValue();
            $decrypted = ($raw !== null && $entity->isEncrypted())
                ? $this->crypto->decrypt($raw, $this->buildAad($key))
                : $raw;

            $result[$key] = [
                'value' => $decrypted,
                'is_encrypted' => $entity->isEncrypted(),
            ];
        }

        return $result;
    }

    /**
     * Schlüsselt alle verschlüsselten Einstellungen atomar auf einen neuen 32-Byte-Master-Key um (ASVS V11.2.2).
     */
    public function reEncryptAllSecrets(string $newMasterKeyBytes): int
    {
        $rotatedCount = 0;

        $this->entityManager->wrapInTransaction(function () use ($newMasterKeyBytes, &$rotatedCount): void {
            /** @var list<AppSetting> $entities */
            $entities = $this->entityManager->getRepository(AppSetting::class)->findBy(['isEncrypted' => true]);
            $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

            foreach ($entities as $entity) {
                $raw = $entity->getSettingValue();
                if ($raw === null || $raw === '') {
                    continue;
                }

                $aad = $this->buildAad($entity->getSettingKey());
                $reEncrypted = $this->crypto->reEncrypt($raw, $newMasterKeyBytes, $aad);
                $entity->updateValue($reEncrypted, true, $now);
                $rotatedCount++;
            }

            $this->entityManager->flush();
        });

        $this->clearCache();

        return $rotatedCount;
    }

    public function isSensitiveKey(string $key): bool
    {
        $normalized = strtolower($key);
        if (in_array($normalized, self::SENSITIVE_KEYS, true)) {
            return true;
        }

        // Einweg-Hashes (z. B. cron.token_hash) sind keine entschlüsselbaren Secrets.
        if (str_ends_with($normalized, '_hash') || str_ends_with($normalized, '.hash')) {
            return false;
        }

        return preg_match('/(?:^|[._])(password|passwd|secret|token|api_key|apikey|private_key)$/', $normalized) === 1;
    }

    public function clearCache(): void
    {
        $this->cache = [];
    }

    private function persistSingle(string $key, ?string $value, ?bool $encrypt): void
    {
        $shouldEncrypt = $encrypt ?? $this->isSensitiveKey($key);
        $storedValue = $value;

        if ($value !== null && $shouldEncrypt) {
            $storedValue = $this->crypto->encrypt($value, $this->buildAad($key));
        }

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $entity = $this->entityManager->find(AppSetting::class, $key);

        if ($entity instanceof AppSetting) {
            $entity->updateValue($storedValue, $shouldEncrypt, $now);
        } else {
            $entity = new AppSetting($key, $storedValue, $shouldEncrypt, $now);
            $this->entityManager->persist($entity);
        }

        $this->cache[$key] = $value;
    }

    private function assertValidKey(string $key): void
    {
        if (preg_match('/^[a-z0-9._-]{1,100}$/', $key) !== 1) {
            throw new InvalidArgumentException('Ungültiger Einstellungsschlüssel.');
        }
    }

    private function buildAad(string $key): string
    {
        return 'app_settings:' . $key;
    }
}
