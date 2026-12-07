<?php

declare(strict_types=1);

namespace App\Tests\Integration\Logging;

use App\Domain\Entity\AuditLog;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Logging\LogSanitizer;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Tests für `AuditLogger` und `LogSanitizer` (T1.4 / ASVS V16.2–V16.5).
 */
final class AuditLoggerTest extends TestCase
{
    public function testLogsUtcEventToDatabaseAndMonologWithSecretMaskingAndCrlfStripping(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $testHandler = new TestHandler(Level::Debug);
        $monolog = new Logger('audit-test', [$testHandler]);
        $monolog->setTimezone(new DateTimeZone('UTC'));

        $auditLogger = new AuditLogger($em->getConnection(), $monolog);

        // Zeitstempel in Europe/Vienna (+01:00) muss in UTC konvertiert werden (ASVS V16.2.2)
        $localTime = new DateTimeImmutable('2026-12-07 21:15:00', new DateTimeZone('Europe/Vienna'));

        $auditLogger->log(
            eventType: "auth.login.failed\r\nFAKE_LOG_ENTRY",
            severity: AuditSeverity::Warning,
            actorUserId: 7,
            ipAddress: "198.51.100.20\nX-Injected: 1",
            targetType: 'user',
            targetId: "7\r\nadmin",
            details: [
                'username' => "admin\r\nforged",
                'password' => 'KlartextPasswort123!',
                'Authorization' => 'Bearer geheimer-cron-token-999',
                'nested' => [
                    'totp_secret' => 'JBSWY3DPEHPK3PXP',
                    'note' => 'Fehler mit Bearer abcDEF123456 und $argon2id$v=19$m=65536$salt$hash sowie password=geheim',
                ],
                'cipher' => 'v1:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
            ],
            occurredAt: $localTime,
        );

        // 1. Datenbankeintrag prüfen
        /** @var list<AuditLog> $rows */
        $rows = $em->getRepository(AuditLog::class)->findAll();
        self::assertCount(1, $rows);

        $row = $rows[0];
        self::assertSame('2026-12-07 20:15:00', $row->getOccurredAt()->format('Y-m-d H:i:s'));
        self::assertSame(AuditSeverity::Warning, $row->getSeverity());
        self::assertSame(7, $row->getActorUserId());

        // CRLF-Injection vollständig neutralisiert (ASVS V16.4.1)
        self::assertStringNotContainsString("\r", $row->getEventType());
        self::assertStringNotContainsString("\n", $row->getEventType());
        self::assertStringNotContainsString("\n", (string) $row->getIpAddress());
        self::assertStringNotContainsString("\r", (string) $row->getTargetId());

        $detailsJson = (string) $row->getDetailsJson();
        self::assertStringNotContainsString('KlartextPasswort123!', $detailsJson);
        self::assertStringNotContainsString('geheimer-cron-token-999', $detailsJson);
        self::assertStringNotContainsString('JBSWY3DPEHPK3PXP', $detailsJson);
        self::assertStringNotContainsString('abcDEF123456', $detailsJson);
        self::assertStringNotContainsString('$argon2id$', $detailsJson);
        self::assertStringNotContainsString('password=geheim', $detailsJson);
        self::assertStringNotContainsString('v1:ABCDEFGHIJKLMNOPQRSTUVWXYZ', $detailsJson);
        self::assertStringNotContainsString('\r', $detailsJson);
        self::assertStringNotContainsString('\n', $detailsJson);
        self::assertStringContainsString(LogSanitizer::REDACTED, $detailsJson);

        // 2. Monolog-Eintrag prüfen
        $records = $testHandler->getRecords();
        self::assertCount(1, $records);
        self::assertSame(Level::Warning, $records[0]->level);
        self::assertSame('2026-12-07T20:15:00Z', $records[0]->context['occurred_at_utc']);

        $monologJson = (string) json_encode($records[0]->context);
        self::assertStringNotContainsString('KlartextPasswort123!', $monologJson);
        self::assertStringNotContainsString('geheimer-cron-token-999', $monologJson);
        self::assertStringNotContainsString('JBSWY3DPEHPK3PXP', $monologJson);
    }

    public function testGracefulDegradationWhenAuditTableIsUnavailable(): void
    {
        // Leere SQLite-DB ohne Tabellen -> DB-Insert schlägt fehl, darf aber nicht abstürzen (ASVS V16.5.2).
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: false);
        $testHandler = new TestHandler(Level::Debug);
        $monolog = new Logger('audit-degraded', [$testHandler]);

        $auditLogger = new AuditLogger($em->getConnection(), $monolog);
        $auditLogger->log('security.db_outage_test', AuditSeverity::Critical);

        $records = $testHandler->getRecords();
        self::assertCount(2, $records);
        self::assertSame(Level::Error, $records[0]->level);
        self::assertSame(Level::Critical, $records[1]->level);
    }
}
