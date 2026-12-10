<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Initiales Datenbankschema für Heartbeat Monitoring (alle 16 Tabellen gemäß ADR-06 / Abschnitt 4).
 *
 * Nutzt das plattformunabhängige DBAL-Schema-API, sodass die Migration sowohl auf
 * MySQL/MariaDB (World4You-Produktion) als auch auf SQLite (In-Memory-Tests)
 * exakt identisch und ohne Drift ausführbar ist.
 */
final class Version20261207000001 extends AbstractMigration
{
    public function isTransactional(): bool
    {
        // MySQL/MariaDB führt bei DDL (CREATE/DROP TABLE) einen impliziten Commit aus;
        // transaktionale Migrationen würden sonst DBAL-Savepoints/Nesting-Level korrumpieren.
        return false;
    }

    public function getDescription(): string
    {
        return 'Erstellt das initiale 16-Tabellen-Schema (Benutzer, MFA/Passkeys, Sessions, Standorte, Geräte, Pings, Metriken, Alarmkanäle, Rate-Limits, Cron-Locks, Audit-Logs).';
    }

    public function up(Schema $schema): void
    {
        $targetSchema = $this->buildTargetSchema();

        foreach ($targetSchema->toSql($this->platform) as $sql) {
            $this->addSql($sql);
        }
    }

    public function down(Schema $schema): void
    {
        // Explizite umgekehrte FK-Abhängigkeitsreihenfolge (funktioniert sowohl bei
        // MySQL/InnoDB als auch bei SQLite mit aktiviertem `PRAGMA foreign_keys = ON`).
        $dropOrder = [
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

        foreach ($dropOrder as $tableName) {
            $this->addSql($this->platform->getDropTableSQL($tableName));
        }
    }

    private function buildTargetSchema(): Schema
    {
        $schema = new Schema();

        // 1. app_settings
        $appSettings = $schema->createTable('app_settings');
        $appSettings->addColumn('setting_key', Types::STRING, ['length' => 100]);
        $appSettings->addColumn('setting_value', Types::TEXT, ['notnull' => false]);
        $appSettings->addColumn('is_encrypted', Types::BOOLEAN);
        $appSettings->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $appSettings->setPrimaryKey(['setting_key']);

        // 2. users
        $users = $schema->createTable('users');
        $users->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $users->addColumn('username', Types::STRING, ['length' => 50]);
        $users->addColumn('email', Types::STRING, ['length' => 254]);
        $users->addColumn('password_hash', Types::STRING, ['length' => 255]);
        $users->addColumn('role', Types::STRING, ['length' => 20]);
        $users->addColumn('is_active', Types::BOOLEAN);
        $users->addColumn('must_setup_mfa', Types::BOOLEAN);
        $users->addColumn('totp_secret_enc', Types::TEXT, ['notnull' => false]);
        $users->addColumn('totp_enabled', Types::BOOLEAN);
        $users->addColumn('totp_last_time_slice', Types::INTEGER, ['notnull' => false]);
        $users->addColumn('quiet_hours_enabled', Types::BOOLEAN);
        $users->addColumn('quiet_hours_start', Types::STRING, ['length' => 5, 'notnull' => false]);
        $users->addColumn('quiet_hours_end', Types::STRING, ['length' => 5, 'notnull' => false]);
        $users->addColumn('quiet_hours_tz', Types::STRING, ['length' => 64]);
        $users->addColumn('daily_digest_enabled', Types::BOOLEAN);
        $users->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $users->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $users->setPrimaryKey(['id']);
        $users->addUniqueIndex(['username'], 'uniq_users_username');
        $users->addUniqueIndex(['email'], 'uniq_users_email');

        // 3. user_recovery_codes
        $recoveryCodes = $schema->createTable('user_recovery_codes');
        $recoveryCodes->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $recoveryCodes->addColumn('user_id', Types::INTEGER);
        $recoveryCodes->addColumn('code_hash', Types::STRING, ['length' => 255]);
        $recoveryCodes->addColumn('used_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $recoveryCodes->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $recoveryCodes->setPrimaryKey(['id']);
        $recoveryCodes->addIndex(['user_id'], 'idx_recovery_codes_user');
        $recoveryCodes->addIndex(['user_id', 'used_at'], 'idx_recovery_codes_user_used');
        $recoveryCodes->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_recovery_codes_user');

        // 4. user_passkeys
        $passkeys = $schema->createTable('user_passkeys');
        $passkeys->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $passkeys->addColumn('user_id', Types::INTEGER);
        $passkeys->addColumn('credential_id', Types::STRING, ['length' => 255]);
        $passkeys->addColumn('public_key_credential_source_json', Types::TEXT);
        $passkeys->addColumn('label', Types::STRING, ['length' => 100]);
        $passkeys->addColumn('sign_count', Types::INTEGER);
        $passkeys->addColumn('last_used_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $passkeys->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $passkeys->setPrimaryKey(['id']);
        $passkeys->addUniqueIndex(['credential_id'], 'uniq_user_passkeys_credential_id');
        $passkeys->addIndex(['user_id'], 'idx_user_passkeys_user');
        $passkeys->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_passkeys_user');

        // 5. user_sessions
        $sessions = $schema->createTable('user_sessions');
        $sessions->addColumn('id', Types::STRING, ['length' => 64]);
        $sessions->addColumn('user_id', Types::INTEGER);
        $sessions->addColumn('ip_hash', Types::STRING, ['length' => 64]);
        $sessions->addColumn('user_agent', Types::STRING, ['length' => 255]);
        $sessions->addColumn('csrf_token', Types::STRING, ['length' => 64]);
        $sessions->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $sessions->addColumn('last_activity_at', Types::DATETIME_IMMUTABLE);
        $sessions->addColumn('expires_at', Types::DATETIME_IMMUTABLE);
        $sessions->addColumn('reauthenticated_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $sessions->addColumn('revoked_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $sessions->setPrimaryKey(['id']);
        $sessions->addIndex(['user_id'], 'idx_user_sessions_user');
        $sessions->addIndex(['user_id', 'revoked_at'], 'idx_user_sessions_user_revoked');
        $sessions->addIndex(['expires_at'], 'idx_user_sessions_expires_at');
        $sessions->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_sessions_user');

        // 6. locations
        $locations = $schema->createTable('locations');
        $locations->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $locations->addColumn('name', Types::STRING, ['length' => 80]);
        $locations->addColumn('ping_key', Types::STRING, ['length' => 64]);
        $locations->addColumn('is_paused', Types::BOOLEAN);
        $locations->addColumn('paused_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $locations->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $locations->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $locations->setPrimaryKey(['id']);
        $locations->addUniqueIndex(['ping_key'], 'uniq_locations_ping_key');

        // 7. user_locations
        $userLocations = $schema->createTable('user_locations');
        $userLocations->addColumn('user_id', Types::INTEGER);
        $userLocations->addColumn('location_id', Types::INTEGER);
        $userLocations->setPrimaryKey(['user_id', 'location_id']);
        $userLocations->addIndex(['user_id']);
        $userLocations->addIndex(['location_id']);
        $userLocations->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_locations_user');
        $userLocations->addForeignKeyConstraint('locations', ['location_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_locations_location');

        // 8. devices
        $devices = $schema->createTable('devices');
        $devices->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $devices->addColumn('location_id', Types::INTEGER);
        $devices->addColumn('name', Types::STRING, ['length' => 100]);
        $devices->addColumn('placement', Types::STRING, ['length' => 100, 'notnull' => false]);
        $devices->addColumn('slug', Types::STRING, ['length' => 80]);
        $devices->addColumn('ping_uuid', Types::STRING, ['length' => 36]);
        $devices->addColumn('ping_token', Types::STRING, ['length' => 64]);
        $devices->addColumn('description', Types::TEXT, ['notnull' => false]);
        $devices->addColumn('schedule_type', Types::STRING, ['length' => 16]);
        $devices->addColumn('interval_seconds', Types::INTEGER, ['notnull' => false]);
        $devices->addColumn('cron_expression', Types::STRING, ['length' => 100, 'notnull' => false]);
        $devices->addColumn('cron_timezone', Types::STRING, ['length' => 64]);
        $devices->addColumn('grace_seconds', Types::INTEGER);
        $devices->addColumn('filter_rules_json', Types::TEXT, ['notnull' => false]);
        $devices->addColumn('status', Types::STRING, ['length' => 16]);
        $devices->addColumn('is_paused', Types::BOOLEAN);
        $devices->addColumn('paused_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('last_ping_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('last_start_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('last_status_change_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('next_due_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('last_alert_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $devices->addColumn('last_metrics_json', Types::TEXT, ['notnull' => false]);
        $devices->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $devices->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $devices->setPrimaryKey(['id']);
        $devices->addUniqueIndex(['location_id', 'slug'], 'uniq_devices_location_slug');
        $devices->addUniqueIndex(['ping_uuid'], 'uniq_devices_ping_uuid');
        $devices->addUniqueIndex(['ping_token'], 'uniq_devices_ping_token');
        $devices->addIndex(['status', 'next_due_at'], 'idx_devices_status_due');
        $devices->addIndex(['location_id'], 'idx_devices_location');
        $devices->addForeignKeyConstraint('locations', ['location_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_devices_location');

        // 9. metric_rules
        $metricRules = $schema->createTable('metric_rules');
        $metricRules->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $metricRules->addColumn('device_id', Types::INTEGER);
        $metricRules->addColumn('metric_key', Types::STRING, ['length' => 64]);
        $metricRules->addColumn('operator', Types::STRING, ['length' => 16]);
        $metricRules->addColumn('threshold_value', Types::STRING, ['length' => 255]);
        $metricRules->addColumn('severity', Types::STRING, ['length' => 16]);
        $metricRules->addColumn('is_enabled', Types::BOOLEAN);
        $metricRules->addColumn('description', Types::STRING, ['length' => 255, 'notnull' => false]);
        $metricRules->setPrimaryKey(['id']);
        $metricRules->addIndex(['device_id'], 'idx_metric_rules_device');
        $metricRules->addIndex(['device_id', 'metric_key'], 'idx_metric_rules_device_key');
        $metricRules->addForeignKeyConstraint('devices', ['device_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_metric_rules_device');

        // 10. pings
        $pings = $schema->createTable('pings');
        $pings->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $pings->addColumn('device_id', Types::INTEGER);
        $pings->addColumn('adapter', Types::STRING, ['length' => 24]);
        $pings->addColumn('signal_type', Types::STRING, ['length' => 16]);
        $pings->addColumn('exit_code', Types::INTEGER, ['notnull' => false]);
        $pings->addColumn('duration_ms', Types::INTEGER, ['notnull' => false]);
        $pings->addColumn('remote_ip', Types::STRING, ['length' => 45, 'notnull' => false]);
        $pings->addColumn('user_agent', Types::STRING, ['length' => 255, 'notnull' => false]);
        $pings->addColumn('body_excerpt', Types::TEXT, ['notnull' => false]);
        $pings->addColumn('metrics_json', Types::TEXT, ['notnull' => false]);
        $pings->addColumn('run_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $pings->addColumn('received_at', Types::DATETIME_IMMUTABLE);
        $pings->setPrimaryKey(['id']);
        $pings->addIndex(['device_id'], 'idx_pings_device');
        $pings->addIndex(['device_id', 'received_at'], 'idx_pings_device_received');
        $pings->addIndex(['received_at'], 'idx_pings_received_at');
        $pings->addIndex(['device_id', 'run_id'], 'idx_pings_device_run_id');
        $pings->addForeignKeyConstraint('devices', ['device_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_pings_device');

        // 11. device_metrics
        $deviceMetrics = $schema->createTable('device_metrics');
        $deviceMetrics->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $deviceMetrics->addColumn('device_id', Types::INTEGER);
        $deviceMetrics->addColumn('ping_id', Types::INTEGER, ['notnull' => false]);
        $deviceMetrics->addColumn('metric_key', Types::STRING, ['length' => 64]);
        $deviceMetrics->addColumn('value_numeric', Types::FLOAT, ['notnull' => false]);
        $deviceMetrics->addColumn('value_text', Types::STRING, ['length' => 255, 'notnull' => false]);
        $deviceMetrics->addColumn('unit', Types::STRING, ['length' => 32, 'notnull' => false]);
        $deviceMetrics->addColumn('recorded_at', Types::DATETIME_IMMUTABLE);
        $deviceMetrics->setPrimaryKey(['id']);
        $deviceMetrics->addIndex(['device_id'], 'idx_device_metrics_device');
        $deviceMetrics->addIndex(['device_id', 'metric_key', 'recorded_at'], 'idx_device_metrics_series');
        $deviceMetrics->addIndex(['recorded_at'], 'idx_device_metrics_recorded_at');
        $deviceMetrics->addIndex(['ping_id'], 'idx_device_metrics_ping');
        $deviceMetrics->addForeignKeyConstraint('devices', ['device_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_device_metrics_device');
        $deviceMetrics->addForeignKeyConstraint('pings', ['ping_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_device_metrics_ping');

        // 12. notification_channels
        $channels = $schema->createTable('notification_channels');
        $channels->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $channels->addColumn('user_id', Types::INTEGER);
        $channels->addColumn('type', Types::STRING, ['length' => 24]);
        $channels->addColumn('label', Types::STRING, ['length' => 100]);
        $channels->addColumn('config_enc', Types::TEXT);
        $channels->addColumn('is_enabled', Types::BOOLEAN);
        $channels->addColumn('is_fallback_email', Types::BOOLEAN);
        $channels->addColumn('notify_on_down', Types::BOOLEAN);
        $channels->addColumn('notify_on_warning', Types::BOOLEAN);
        $channels->addColumn('notify_on_up', Types::BOOLEAN);
        $channels->addColumn('repeat_interval_minutes', Types::INTEGER);
        $channels->addColumn('scope_json', Types::TEXT, ['notnull' => false]);
        $channels->addColumn('last_error', Types::STRING, ['length' => 500, 'notnull' => false]);
        $channels->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $channels->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $channels->setPrimaryKey(['id']);
        $channels->addIndex(['user_id'], 'idx_notification_channels_user');
        $channels->addIndex(['user_id', 'is_enabled'], 'idx_notification_channels_user_enabled');
        $channels->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_notification_channels_user');

        // 13. notification_logs
        $notificationLogs = $schema->createTable('notification_logs');
        $notificationLogs->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $notificationLogs->addColumn('channel_id', Types::INTEGER, ['notnull' => false]);
        $notificationLogs->addColumn('device_id', Types::INTEGER, ['notnull' => false]);
        $notificationLogs->addColumn('event_type', Types::STRING, ['length' => 16]);
        $notificationLogs->addColumn('status', Types::STRING, ['length' => 24]);
        $notificationLogs->addColumn('error_message', Types::STRING, ['length' => 500, 'notnull' => false]);
        $notificationLogs->addColumn('sent_at', Types::DATETIME_IMMUTABLE);
        $notificationLogs->setPrimaryKey(['id']);
        $notificationLogs->addIndex(['channel_id'], 'idx_notification_logs_channel');
        $notificationLogs->addIndex(['device_id'], 'idx_notification_logs_device');
        $notificationLogs->addIndex(['device_id', 'sent_at'], 'idx_notification_logs_device_sent');
        $notificationLogs->addIndex(['channel_id', 'sent_at'], 'idx_notification_logs_channel_sent');
        $notificationLogs->addIndex(['sent_at'], 'idx_notification_logs_sent_at');
        $notificationLogs->addForeignKeyConstraint('notification_channels', ['channel_id'], ['id'], ['onDelete' => 'SET NULL'], 'fk_notification_logs_channel');
        $notificationLogs->addForeignKeyConstraint('devices', ['device_id'], ['id'], ['onDelete' => 'SET NULL'], 'fk_notification_logs_device');

        // 14. rate_limits
        $rateLimits = $schema->createTable('rate_limits');
        $rateLimits->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $rateLimits->addColumn('bucket_key', Types::STRING, ['length' => 128]);
        $rateLimits->addColumn('attempts', Types::INTEGER);
        $rateLimits->addColumn('window_start', Types::DATETIME_IMMUTABLE);
        $rateLimits->addColumn('locked_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $rateLimits->setPrimaryKey(['id']);
        $rateLimits->addUniqueIndex(['bucket_key'], 'uniq_rate_limits_bucket_key');
        $rateLimits->addIndex(['locked_until'], 'idx_rate_limits_locked_until');

        // 15. cron_locks
        $cronLocks = $schema->createTable('cron_locks');
        $cronLocks->addColumn('lock_name', Types::STRING, ['length' => 64]);
        $cronLocks->addColumn('locked_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $cronLocks->addColumn('last_run_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $cronLocks->addColumn('last_status', Types::STRING, ['length' => 32, 'notnull' => false]);
        $cronLocks->addColumn('last_duration_ms', Types::INTEGER, ['notnull' => false]);
        $cronLocks->addColumn('meta_json', Types::TEXT, ['notnull' => false]);
        $cronLocks->setPrimaryKey(['lock_name']);

        // 16. audit_logs
        $auditLogs = $schema->createTable('audit_logs');
        $auditLogs->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $auditLogs->addColumn('occurred_at', Types::DATETIME_IMMUTABLE);
        $auditLogs->addColumn('event_type', Types::STRING, ['length' => 64]);
        $auditLogs->addColumn('severity', Types::STRING, ['length' => 16]);
        $auditLogs->addColumn('actor_user_id', Types::INTEGER, ['notnull' => false]);
        $auditLogs->addColumn('ip_address', Types::STRING, ['length' => 45, 'notnull' => false]);
        $auditLogs->addColumn('target_type', Types::STRING, ['length' => 64, 'notnull' => false]);
        $auditLogs->addColumn('target_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $auditLogs->addColumn('details_json', Types::TEXT, ['notnull' => false]);
        $auditLogs->setPrimaryKey(['id']);
        $auditLogs->addIndex(['occurred_at'], 'idx_audit_logs_occurred_at');
        $auditLogs->addIndex(['event_type'], 'idx_audit_logs_event_type');
        $auditLogs->addIndex(['actor_user_id'], 'idx_audit_logs_actor_user_id');

        return $schema;
    }
}
