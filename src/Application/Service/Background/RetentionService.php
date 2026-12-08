<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;

/**
 * Automatisches Datenbank-Retention- & Hygiene-Pruning (ADR-09, ADR-11, T5.4).
 *
 * Schützt das MySQL-Speicherlimit auf World4You Shared-Webhosting und setzt Datensparsamkeit um
 * (OWASP ASVS 5.0.0 V2.3.4, V14.2.7):
 * - Löscht veraltete `device_metrics`, `pings`, `notification_logs` und `audit_logs` exakt nach konfigurierten Tagen
 * - Entkoppelt `device_metrics.ping_id` vor dem Ping-Pruning, damit länger aufbewahrte Metriken nicht kaskadierend verschwinden
 * - Bereinigt abgelaufene `rate_limits` und alte abgelaufene/widerrufene `user_sessions`
 */
final readonly class RetentionService
{
    private const int DEFAULT_PINGS_DAYS = 90;
    private const int DEFAULT_METRICS_DAYS = 90;
    private const int DEFAULT_NOTIFICATION_LOGS_DAYS = 90;
    private const int DEFAULT_AUDIT_LOGS_DAYS = 365;
    private const int MIN_OPERATIONAL_DAYS = 1;
    private const int MIN_AUDIT_DAYS = 30;
    private const int MAX_RETENTION_DAYS = 3650;

    public function __construct(
        private Connection $connection,
        private SettingsService $settingsService,
        private RateLimiterService $rateLimiter,
        private SessionService $sessionService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Führt das Pruning idempotent maximal 1× pro UTC-Kalendertag aus (für den periodischen `/cron/run`-Lauf).
     */
    public function pruneIfDue(?DateTimeImmutable $now = null): RetentionPruneResult
    {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $todayUtc = $utcNow->format('Y-m-d');

        $lastRunDate = trim($this->settingsService->get(SettingsService::KEY_RETENTION_LAST_RUN_DATE) ?? '');
        if ($lastRunDate === $todayUtc) {
            return new RetentionPruneResult(executed: false, skippedReason: 'already_ran_today');
        }

        $result = $this->pruneNow($utcNow);
        $this->settingsService->set(SettingsService::KEY_RETENTION_LAST_RUN_DATE, $todayUtc);

        return $result;
    }

    /**
     * Führt alle konfigurierten Retention-Löschungen sofort aus (ohne Tages-Guard).
     */
    public function pruneNow(?DateTimeImmutable $now = null): RetentionPruneResult
    {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $pingsDays = $this->clampDays(
            $this->settingsService->getInt(SettingsService::KEY_RETENTION_PINGS_DAYS, self::DEFAULT_PINGS_DAYS),
            self::MIN_OPERATIONAL_DAYS,
        );
        $metricsDays = $this->clampDays(
            $this->settingsService->getInt(SettingsService::KEY_RETENTION_METRICS_DAYS, self::DEFAULT_METRICS_DAYS),
            self::MIN_OPERATIONAL_DAYS,
        );
        $notificationLogsDays = $this->clampDays(
            $this->settingsService->getInt(SettingsService::KEY_RETENTION_NOTIFICATION_LOGS_DAYS, self::DEFAULT_NOTIFICATION_LOGS_DAYS),
            self::MIN_OPERATIONAL_DAYS,
        );
        $auditLogsDays = $this->clampDays(
            $this->settingsService->getInt(SettingsService::KEY_RETENTION_AUDIT_LOGS_DAYS, self::DEFAULT_AUDIT_LOGS_DAYS),
            self::MIN_AUDIT_DAYS,
        );

        $pingsCutoff = $utcNow->modify('-' . $pingsDays . ' days')->format('Y-m-d H:i:s');
        $metricsCutoff = $utcNow->modify('-' . $metricsDays . ' days')->format('Y-m-d H:i:s');
        $notifCutoff = $utcNow->modify('-' . $notificationLogsDays . ' days')->format('Y-m-d H:i:s');
        $auditCutoff = $utcNow->modify('-' . $auditLogsDays . ' days')->format('Y-m-d H:i:s');

        // 1. Veraltete Zeitreihen-Metriken löschen
        $deletedMetrics = (int) $this->connection->executeStatement(
            'DELETE FROM device_metrics WHERE recorded_at < :cutoff',
            ['cutoff' => $metricsCutoff],
        );

        // 2. Verbleibende Metriken von zu löschenden Pings entkoppeln (schützt längere Metrik-Retention vor ON DELETE CASCADE)
        $this->connection->executeStatement(
            'UPDATE device_metrics SET ping_id = NULL WHERE ping_id IN (SELECT id FROM pings WHERE received_at < :cutoff)',
            ['cutoff' => $pingsCutoff],
        );

        // 3. Veraltete Pings löschen
        $deletedPings = (int) $this->connection->executeStatement(
            'DELETE FROM pings WHERE received_at < :cutoff',
            ['cutoff' => $pingsCutoff],
        );

        // 4. Veraltete Benachrichtigungs-Logs löschen
        $deletedNotificationLogs = (int) $this->connection->executeStatement(
            'DELETE FROM notification_logs WHERE sent_at < :cutoff',
            ['cutoff' => $notifCutoff],
        );

        // 5. Veraltete Audit-Logs löschen (mindestens 30 Tage Sicherheits-Aufbewahrung)
        $deletedAuditLogs = (int) $this->connection->executeStatement(
            'DELETE FROM audit_logs WHERE occurred_at < :cutoff',
            ['cutoff' => $auditCutoff],
        );

        // 6. Abgelaufene Rate-Limit-Buckets & alte Sessions bereinigen
        $deletedRateLimits = $this->rateLimiter->pruneExpired(86400, $utcNow);
        $deletedSessions = $this->sessionService->pruneExpired(7, $utcNow);

        $result = new RetentionPruneResult(
            executed: true,
            deletedPings: $deletedPings,
            deletedMetrics: $deletedMetrics,
            deletedNotificationLogs: $deletedNotificationLogs,
            deletedAuditLogs: $deletedAuditLogs,
            deletedRateLimits: $deletedRateLimits,
            deletedSessions: $deletedSessions,
        );

        if ($result->getTotalDeleted() > 0) {
            $this->auditLogger->log(
                eventType: 'retention.pruned',
                severity: AuditSeverity::Info,
                actorUserId: null,
                ipAddress: null,
                targetType: 'system',
                targetId: 'retention',
                details: [
                    'pings' => $deletedPings,
                    'metrics' => $deletedMetrics,
                    'notification_logs' => $deletedNotificationLogs,
                    'audit_logs' => $deletedAuditLogs,
                    'rate_limits' => $deletedRateLimits,
                    'sessions' => $deletedSessions,
                ],
                occurredAt: $utcNow,
            );
        }

        return $result;
    }

    private function clampDays(int $days, int $minDays): int
    {
        return max($minDays, min(self::MAX_RETENTION_DAYS, $days));
    }
}
