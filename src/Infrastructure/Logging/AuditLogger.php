<?php

declare(strict_types=1);

namespace App\Infrastructure\Logging;

use App\Domain\Enum\AuditSeverity;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Zentrales Sicherheits-Audit-Logging (ASVS 5.0.0 V16.2.1–V16.4.2).
 *
 * Schreibt jedes Sicherheitsereignis mit UTC-Zeitstempel sowohl:
 * 1. Append-only in die MySQL-Tabelle `audit_logs` (über parametrisiertes DBAL-Insert,
 *    unabhängig vom Doctrine-UnitOfWork-Zustand) als auch
 * 2. strukturiert als JSON in den PSR-3-/Monolog-Logger (`var/log/app.log`).
 *
 * Geheimnisse werden rekursiv maskiert (`V16.2.5`), Steuerzeichen/CRLF neutralisiert (`V16.4.1`).
 * Bei einem DB-Fehler degradiert der Logger kontrolliert auf das Dateilog (`V16.5.2`).
 */
final readonly class AuditLogger
{
    public function __construct(
        private Connection $connection,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * Protokolliert ein sicherheitsrelevantes Ereignis in DB und strukturiertem Log.
     *
     * @param array<string, mixed> $details
     */
    public function log(
        string $eventType,
        AuditSeverity $severity = AuditSeverity::Info,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        ?string $targetType = null,
        ?string $targetId = null,
        array $details = [],
        ?DateTimeImmutable $occurredAt = null,
    ): void {
        $utcTime = ($occurredAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $cleanEventType = LogSanitizer::sanitizeString($eventType, 64);
        if ($cleanEventType === '') {
            $cleanEventType = 'unknown.event';
        }

        $cleanIp = $ipAddress !== null ? LogSanitizer::sanitizeString($ipAddress, 45) : null;
        if ($cleanIp === '') {
            $cleanIp = null;
        }

        $cleanTargetType = $targetType !== null ? LogSanitizer::sanitizeString($targetType, 64) : null;
        if ($cleanTargetType === '') {
            $cleanTargetType = null;
        }

        $cleanTargetId = $targetId !== null ? LogSanitizer::sanitizeString($targetId, 64) : null;
        if ($cleanTargetId === '') {
            $cleanTargetId = null;
        }

        $cleanDetails = LogSanitizer::sanitizeContext($details);
        $detailsJson = $cleanDetails !== []
            ? json_encode($cleanDetails, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
            : null;
        if ($detailsJson === false) {
            $detailsJson = null;
        }

        // 1. In `audit_logs` persistieren (Graceful Degradation bei DB-Ausfall, ASVS V16.5.2).
        try {
            $this->connection->insert('audit_logs', [
                'occurred_at' => $utcTime->format('Y-m-d H:i:s'),
                'event_type' => $cleanEventType,
                'severity' => $severity->value,
                'actor_user_id' => $actorUserId,
                'ip_address' => $cleanIp,
                'target_type' => $cleanTargetType,
                'target_id' => $cleanTargetId,
                'details_json' => $detailsJson,
            ]);
        } catch (Throwable $dbError) {
            $this->logger->error('Audit-Log konnte nicht in die Datenbank geschrieben werden.', [
                'event_type' => $cleanEventType,
                'error_class' => $dbError::class,
            ]);
        }

        // 2. Strukturiert in Monolog schreiben (UTC ISO-8601, korrelierbare Metadaten, V16.2.1–V16.2.4).
        $logContext = [
            'audit' => true,
            'occurred_at_utc' => $utcTime->format('Y-m-d\TH:i:s\Z'),
            'event_type' => $cleanEventType,
            'severity' => $severity->value,
            'actor_user_id' => $actorUserId,
            'ip_address' => $cleanIp,
            'target_type' => $cleanTargetType,
            'target_id' => $cleanTargetId,
            'details' => $cleanDetails,
        ];

        match ($severity) {
            AuditSeverity::Critical => $this->logger->critical('audit.' . $cleanEventType, $logContext),
            AuditSeverity::Warning => $this->logger->warning('audit.' . $cleanEventType, $logContext),
            AuditSeverity::Info => $this->logger->info('audit.' . $cleanEventType, $logContext),
        };
    }
}
