<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use InvalidArgumentException;

/**
 * Zentrale, strikt gewhitelistete Schema- & Format-Definition für Pure-PHP-Backups (T6.7).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V5.1.1 / V5.2.1: Explizite Limits für Dateigröße (max. 50 MiB), Dateiendung (`.hbbak`) und KDF-Ressourcen
 * - V5.2.2: Feste Format-Signatur (`HBBAK1`), Formatversion (`1`) und strikte Tabellen-/Spalten-Allowlist
 * - V5.2.3: Maximale unkomprimierte Payload-Größe (100 MiB) gegen Zip-/Gzip-Bomben
 * - V11.4.4: Sichere Argon2id-Parameter-Grenzen (Standard: 64 MiB, 3 Iterationen; World4You-tauglich)
 */
final class BackupSchemaDefinition
{
    public const string MAGIC = 'HBBAK1';
    public const int FORMAT_VERSION = 1;
    public const string APP_IDENTIFIER = 'heartbeat-monitoring';
    public const string CURRENT_SCHEMA_VERSION = '20261208000001';

    /** @var list<string> */
    public const array SUPPORTED_SCHEMA_VERSIONS = [
        self::CURRENT_SCHEMA_VERSION,
    ];

    public const string BACKUP_FILE_EXTENSION = '.hbbak';
    public const string SQL_FILE_EXTENSION = '.sql';

    public const int MAX_UPLOAD_BYTES = 52_428_800; // 50 MiB (ASVS V5.1.1 / V5.2.1)
    public const int MAX_UNCOMPRESSED_BYTES = 104_857_600; // 100 MiB (ASVS V5.1.1 / V5.2.3)

    public const int MIN_PASSWORD_LENGTH = 12;
    public const int MAX_PASSWORD_LENGTH = 128;

    public const string KDF_ALGORITHM = 'argon2id13';
    public const string CIPHER_ALGORITHM = 'xchacha20poly1305-ietf';

    // 64 MiB & 3 Iterationen: erfüllt OWASP Argon2id-Empfehlungen und läuft stabil im World4You Shared-Hosting
    public const int DEFAULT_KDF_OPSLIMIT = 3;
    public const int DEFAULT_KDF_MEMLIMIT = 67_108_864; // 64 MiB

    // Sichere Unter- und Obergrenzen beim Einlesen gegen schwache KDFs oder DoS-Speicherüberläufe
    public const int MIN_KDF_OPSLIMIT = 2;
    public const int MAX_KDF_OPSLIMIT = 10;
    public const int MIN_KDF_MEMLIMIT = 8_388_608; // 8 MiB
    public const int MAX_KDF_MEMLIMIT = 268_435_456; // 256 MiB

    public const string COL_INT = 'int';
    public const string COL_FLOAT = 'float';
    public const string COL_BOOL = 'bool';
    public const string COL_STRING = 'string';
    public const string COL_DATETIME = 'datetime';

    /**
     * Insert-Reihenfolge (Parents vor Children) für referentielle Integrität unter MySQL & SQLite.
     *
     * @var list<string>
     */
    public const array INSERT_ORDER = [
        'app_settings',
        'users',
        'locations',
        'user_recovery_codes',
        'user_passkeys',
        'user_sessions',
        'user_locations',
        'devices',
        'metric_rules',
        'pings',
        'device_metrics',
        'notification_channels',
        'notification_logs',
        'rate_limits',
        'cron_locks',
        'audit_logs',
        'component_updates',
        'cloud_backup_targets',
    ];

    /**
     * Lösch-Reihenfolge (Children vor Parents), kompatibel mit `PRAGMA foreign_keys = ON` & InnoDB.
     *
     * @var list<string>
     */
    public const array DELETE_ORDER = [
        'cloud_backup_targets',
        'component_updates',
        'notification_logs',
        'notification_channels',
        'device_metrics',
        'pings',
        'metric_rules',
        'devices',
        'user_locations',
        'user_sessions',
        'user_passkeys',
        'user_recovery_codes',
        'locations',
        'users',
        'audit_logs',
        'cron_locks',
        'rate_limits',
        'app_settings',
    ];

    /**
     * Ephemere Tabellen, deren Laufzeitdaten bewusst nicht im Backup-Export enthalten sind
     * (verhindert Session-Replay / alte Sperren nach Restore).
     *
     * @var list<string>
     */
    public const array EPHEMERAL_TABLES = [
        'user_sessions',
        'rate_limits',
    ];

    /**
     * Deterministische Sortierspalten je Tabelle für reproduzierbare Exporte.
     *
     * @var array<string, string>
     */
    public const array ORDER_BY_COLUMNS = [
        'app_settings' => 'setting_key ASC',
        'users' => 'id ASC',
        'locations' => 'id ASC',
        'user_recovery_codes' => 'id ASC',
        'user_passkeys' => 'id ASC',
        'user_sessions' => 'id ASC',
        'user_locations' => 'user_id ASC, location_id ASC',
        'devices' => 'id ASC',
        'metric_rules' => 'id ASC',
        'pings' => 'id ASC',
        'device_metrics' => 'id ASC',
        'notification_channels' => 'id ASC',
        'notification_logs' => 'id ASC',
        'rate_limits' => 'id ASC',
        'cron_locks' => 'lock_name ASC',
        'audit_logs' => 'id ASC',
        'component_updates' => 'id ASC',
        'cloud_backup_targets' => 'id ASC',
    ];

    /**
     * Vollständige Spalten-Allowlist aller 17 Datenbanktabellen inkl. Typ und Nullability.
     *
     * @var array<string, array<string, array{type: string, nullable: bool}>>
     */
    private const array TABLE_COLUMNS = [
        'app_settings' => [
            'setting_key' => ['type' => self::COL_STRING, 'nullable' => false],
            'setting_value' => ['type' => self::COL_STRING, 'nullable' => true],
            'is_encrypted' => ['type' => self::COL_BOOL, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'users' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'username' => ['type' => self::COL_STRING, 'nullable' => false],
            'email' => ['type' => self::COL_STRING, 'nullable' => false],
            'password_hash' => ['type' => self::COL_STRING, 'nullable' => false],
            'role' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_active' => ['type' => self::COL_BOOL, 'nullable' => false],
            'must_setup_mfa' => ['type' => self::COL_BOOL, 'nullable' => false],
            'totp_secret_enc' => ['type' => self::COL_STRING, 'nullable' => true],
            'totp_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'totp_last_time_slice' => ['type' => self::COL_INT, 'nullable' => true],
            'quiet_hours_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'quiet_hours_start' => ['type' => self::COL_STRING, 'nullable' => true],
            'quiet_hours_end' => ['type' => self::COL_STRING, 'nullable' => true],
            'quiet_hours_tz' => ['type' => self::COL_STRING, 'nullable' => false],
            'daily_digest_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'locations' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'name' => ['type' => self::COL_STRING, 'nullable' => false],
            'ping_key' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_paused' => ['type' => self::COL_BOOL, 'nullable' => false],
            'paused_until' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'user_recovery_codes' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'user_id' => ['type' => self::COL_INT, 'nullable' => false],
            'code_hash' => ['type' => self::COL_STRING, 'nullable' => false],
            'used_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'user_passkeys' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'user_id' => ['type' => self::COL_INT, 'nullable' => false],
            'credential_id' => ['type' => self::COL_STRING, 'nullable' => false],
            'public_key_credential_source_json' => ['type' => self::COL_STRING, 'nullable' => false],
            'label' => ['type' => self::COL_STRING, 'nullable' => false],
            'sign_count' => ['type' => self::COL_INT, 'nullable' => false],
            'last_used_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'user_sessions' => [
            'id' => ['type' => self::COL_STRING, 'nullable' => false],
            'user_id' => ['type' => self::COL_INT, 'nullable' => false],
            'ip_hash' => ['type' => self::COL_STRING, 'nullable' => false],
            'user_agent' => ['type' => self::COL_STRING, 'nullable' => false],
            'csrf_token' => ['type' => self::COL_STRING, 'nullable' => false],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'last_activity_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'expires_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'reauthenticated_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'revoked_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
        ],
        'user_locations' => [
            'user_id' => ['type' => self::COL_INT, 'nullable' => false],
            'location_id' => ['type' => self::COL_INT, 'nullable' => false],
        ],
        'devices' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'location_id' => ['type' => self::COL_INT, 'nullable' => false],
            'name' => ['type' => self::COL_STRING, 'nullable' => false],
            'placement' => ['type' => self::COL_STRING, 'nullable' => true],
            'slug' => ['type' => self::COL_STRING, 'nullable' => false],
            'ping_uuid' => ['type' => self::COL_STRING, 'nullable' => false],
            'ping_token' => ['type' => self::COL_STRING, 'nullable' => false],
            'description' => ['type' => self::COL_STRING, 'nullable' => true],
            'schedule_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'interval_seconds' => ['type' => self::COL_INT, 'nullable' => true],
            'cron_expression' => ['type' => self::COL_STRING, 'nullable' => true],
            'cron_timezone' => ['type' => self::COL_STRING, 'nullable' => false],
            'grace_seconds' => ['type' => self::COL_INT, 'nullable' => false],
            'filter_rules_json' => ['type' => self::COL_STRING, 'nullable' => true],
            'status' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_paused' => ['type' => self::COL_BOOL, 'nullable' => false],
            'paused_until' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_ping_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_start_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_status_change_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'next_due_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_alert_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_metrics_json' => ['type' => self::COL_STRING, 'nullable' => true],
            'metric_display_config_json' => ['type' => self::COL_STRING, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'metric_rules' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'device_id' => ['type' => self::COL_INT, 'nullable' => false],
            'metric_key' => ['type' => self::COL_STRING, 'nullable' => false],
            'operator' => ['type' => self::COL_STRING, 'nullable' => false],
            'threshold_value' => ['type' => self::COL_STRING, 'nullable' => false],
            'severity' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'description' => ['type' => self::COL_STRING, 'nullable' => true],
        ],
        'pings' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'device_id' => ['type' => self::COL_INT, 'nullable' => false],
            'adapter' => ['type' => self::COL_STRING, 'nullable' => false],
            'signal_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'exit_code' => ['type' => self::COL_INT, 'nullable' => true],
            'duration_ms' => ['type' => self::COL_INT, 'nullable' => true],
            'remote_ip' => ['type' => self::COL_STRING, 'nullable' => true],
            'user_agent' => ['type' => self::COL_STRING, 'nullable' => true],
            'body_excerpt' => ['type' => self::COL_STRING, 'nullable' => true],
            'metrics_json' => ['type' => self::COL_STRING, 'nullable' => true],
            'run_id' => ['type' => self::COL_STRING, 'nullable' => true],
            'received_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'device_metrics' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'device_id' => ['type' => self::COL_INT, 'nullable' => false],
            'ping_id' => ['type' => self::COL_INT, 'nullable' => true],
            'metric_key' => ['type' => self::COL_STRING, 'nullable' => false],
            'value_numeric' => ['type' => self::COL_FLOAT, 'nullable' => true],
            'value_text' => ['type' => self::COL_STRING, 'nullable' => true],
            'unit' => ['type' => self::COL_STRING, 'nullable' => true],
            'recorded_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'notification_channels' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'user_id' => ['type' => self::COL_INT, 'nullable' => false],
            'type' => ['type' => self::COL_STRING, 'nullable' => false],
            'label' => ['type' => self::COL_STRING, 'nullable' => false],
            'config_enc' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'is_fallback_email' => ['type' => self::COL_BOOL, 'nullable' => false],
            'notify_on_down' => ['type' => self::COL_BOOL, 'nullable' => false],
            'notify_on_warning' => ['type' => self::COL_BOOL, 'nullable' => false],
            'notify_on_up' => ['type' => self::COL_BOOL, 'nullable' => false],
            'repeat_interval_minutes' => ['type' => self::COL_INT, 'nullable' => false],
            'scope_json' => ['type' => self::COL_STRING, 'nullable' => true],
            'last_error' => ['type' => self::COL_STRING, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'notification_logs' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'channel_id' => ['type' => self::COL_INT, 'nullable' => true],
            'device_id' => ['type' => self::COL_INT, 'nullable' => true],
            'event_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'status' => ['type' => self::COL_STRING, 'nullable' => false],
            'error_message' => ['type' => self::COL_STRING, 'nullable' => true],
            'sent_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
        'rate_limits' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'bucket_key' => ['type' => self::COL_STRING, 'nullable' => false],
            'attempts' => ['type' => self::COL_INT, 'nullable' => false],
            'window_start' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'locked_until' => ['type' => self::COL_DATETIME, 'nullable' => true],
        ],
        'cron_locks' => [
            'lock_name' => ['type' => self::COL_STRING, 'nullable' => false],
            'locked_until' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_run_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_status' => ['type' => self::COL_STRING, 'nullable' => true],
            'last_duration_ms' => ['type' => self::COL_INT, 'nullable' => true],
            'meta_json' => ['type' => self::COL_STRING, 'nullable' => true],
        ],
        'audit_logs' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'occurred_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'event_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'severity' => ['type' => self::COL_STRING, 'nullable' => false],
            'actor_user_id' => ['type' => self::COL_INT, 'nullable' => true],
            'ip_address' => ['type' => self::COL_STRING, 'nullable' => true],
            'target_type' => ['type' => self::COL_STRING, 'nullable' => true],
            'target_id' => ['type' => self::COL_STRING, 'nullable' => true],
            'details_json' => ['type' => self::COL_STRING, 'nullable' => true],
        ],
        'component_updates' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'component_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'component_name' => ['type' => self::COL_STRING, 'nullable' => false],
            'installed_version' => ['type' => self::COL_STRING, 'nullable' => false],
            'latest_version' => ['type' => self::COL_STRING, 'nullable' => false],
            'update_type' => ['type' => self::COL_STRING, 'nullable' => false],
            'advisory_id' => ['type' => self::COL_STRING, 'nullable' => true],
            'advisory_title' => ['type' => self::COL_STRING, 'nullable' => true],
            'advisory_url' => ['type' => self::COL_STRING, 'nullable' => true],
            'severity' => ['type' => self::COL_STRING, 'nullable' => false],
            'first_detected_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'last_checked_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'last_notified_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'acknowledged_version' => ['type' => self::COL_STRING, 'nullable' => true],
            'snoozed_until' => ['type' => self::COL_DATETIME, 'nullable' => true],
        ],
        'cloud_backup_targets' => [
            'id' => ['type' => self::COL_INT, 'nullable' => false],
            'name' => ['type' => self::COL_STRING, 'nullable' => false],
            'provider' => ['type' => self::COL_STRING, 'nullable' => false],
            'is_enabled' => ['type' => self::COL_BOOL, 'nullable' => false],
            'config_enc' => ['type' => self::COL_STRING, 'nullable' => false],
            'retention_count' => ['type' => self::COL_INT, 'nullable' => false],
            'last_status' => ['type' => self::COL_STRING, 'nullable' => true],
            'last_run_at' => ['type' => self::COL_DATETIME, 'nullable' => true],
            'last_backup_filename' => ['type' => self::COL_STRING, 'nullable' => true],
            'last_backup_bytes' => ['type' => self::COL_INT, 'nullable' => true],
            'last_error' => ['type' => self::COL_STRING, 'nullable' => true],
            'created_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
            'updated_at' => ['type' => self::COL_DATETIME, 'nullable' => false],
        ],
    ];

    /**
     * @return array<string, array{type: string, nullable: bool}>
     */
    public static function getTableColumns(string $table): array
    {
        if (!isset(self::TABLE_COLUMNS[$table])) {
            throw new InvalidArgumentException('Unbekannte Backup-Tabelle: ' . $table);
        }

        return self::TABLE_COLUMNS[$table];
    }

    public static function isAllowedTable(string $table): bool
    {
        return isset(self::TABLE_COLUMNS[$table]);
    }

    public static function isEphemeralTable(string $table): bool
    {
        return in_array($table, self::EPHEMERAL_TABLES, true);
    }

    /**
     * Erzeugt die deterministische AAD-Zeichenkette für den äußeren Backup-Envelope (ASVS V11.3.3).
     *
     * Jede Manipulation am Header (Schema-Version, KDF-Parameter, Kompression, Dateigrößen-Angabe)
     * bricht sofort die AEAD-Authentifizierung.
     *
     * @param array<string, mixed> $kdfMeta
     * @param array<string, mixed> $cipherMeta
     */
    public static function buildEnvelopeAad(
        string $magic,
        int $formatVersion,
        string $appIdentifier,
        string $schemaVersion,
        string $createdAt,
        array $kdfMeta,
        array $cipherMeta,
        int $uncompressedBytes,
    ): string {
        $encoded = json_encode([
            'magic' => $magic,
            'format_version' => $formatVersion,
            'app' => $appIdentifier,
            'schema_version' => $schemaVersion,
            'created_at' => $createdAt,
            'kdf' => $kdfMeta,
            'cipher' => $cipherMeta,
            'uncompressed_bytes' => $uncompressedBytes,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if ($encoded === false) {
            throw new BackupException('Backup-Header konnte nicht für AAD serialisiert werden.');
        }

        return $encoded;
    }

    /**
     * Validiert eine hochgeladene Backup-Dateiendung (ASVS V5.2.2).
     * Der Dateiname wird niemals für Dateisystempfade verwendet (ASVS V5.3.2).
     */
    public static function hasValidBackupExtension(string $filename): bool
    {
        $trimmed = trim($filename);
        if ($trimmed === '' || preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return false;
        }

        return str_ends_with(strtolower($trimmed), self::BACKUP_FILE_EXTENSION);
    }
}
