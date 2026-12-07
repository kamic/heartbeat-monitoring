<?php

declare(strict_types=1);

namespace App\Tests\Integration\Service;

use App\Application\Service\RateLimiterService;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Integrationstests für `RateLimiterService` (T1.4 / ASVS V2.4.1 / V6.1.1).
 */
final class RateLimiterServiceTest extends TestCase
{
    public function testFixedWindowConsumeLocksAfterLimitAndResetsAutomatically(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $limiter = new RateLimiterService($em->getConnection());
        $t0 = new DateTimeImmutable('2026-12-07 20:00:00', new DateTimeZone('UTC'));

        // 3 erlaubte Aufrufe innerhalb von 60 Sekunden
        $r1 = $limiter->consume('ping_device:42', maxAttempts: 3, windowSeconds: 60, now: $t0);
        self::assertTrue($r1->allowed);
        self::assertSame(1, $r1->attempts);
        self::assertSame(2, $r1->remaining);

        $r2 = $limiter->consume('ping_device:42', maxAttempts: 3, windowSeconds: 60, now: $t0->modify('+10 seconds'));
        self::assertTrue($r2->allowed);
        self::assertSame(1, $r2->remaining);

        $r3 = $limiter->consume('ping_device:42', maxAttempts: 3, windowSeconds: 60, now: $t0->modify('+20 seconds'));
        self::assertTrue($r3->allowed);
        self::assertSame(0, $r3->remaining);

        // 4. Aufruf im selben Fenster wird gesperrt (429)
        $r4 = $limiter->consume('ping_device:42', maxAttempts: 3, windowSeconds: 60, now: $t0->modify('+25 seconds'));
        self::assertFalse($r4->allowed);
        self::assertSame(35, $r4->retryAfterSeconds);
        self::assertNotNull($r4->lockedUntil);

        // Schreibfreier check() meldet ebenfalls gesperrt
        $checkLocked = $limiter->check('ping_device:42', $t0->modify('+30 seconds'));
        self::assertFalse($checkLocked->allowed);
        self::assertSame(30, $checkLocked->retryAfterSeconds);

        // Nach Ablauf des Fensters automatische Entsperrung (ASVS V6.1.1)
        $afterExpiry = $limiter->consume('ping_device:42', maxAttempts: 3, windowSeconds: 60, now: $t0->modify('+61 seconds'));
        self::assertTrue($afterExpiry->allowed);
        self::assertSame(1, $afterExpiry->attempts);
        self::assertSame(2, $afterExpiry->remaining);
    }

    public function testExponentialBackoffEscalatesAndResetsCleanly(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $limiter = new RateLimiterService($em->getConnection());
        $bucket = 'login_user_ip:1:deadbeef';
        $t = new DateTimeImmutable('2026-12-07 20:00:00', new DateTimeZone('UTC'));

        // Fehlversuche 1..4 noch nicht gesperrt
        for ($i = 1; $i <= 4; $i++) {
            $res = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t);
            self::assertTrue($res->allowed);
            self::assertSame($i, $res->attempts);
            self::assertSame(5 - $i, $res->remaining);
        }

        // 5. Fehlversuch -> 15 s Backoff
        $f5 = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t->modify('+10 seconds'));
        self::assertFalse($f5->allowed);
        self::assertSame(15, $f5->retryAfterSeconds);

        // 6. Fehlversuch nach Ablauf der 15 s -> 60 s Backoff
        $f6 = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t->modify('+30 seconds'));
        self::assertFalse($f6->allowed);
        self::assertSame(60, $f6->retryAfterSeconds);

        // 7. Fehlversuch -> 300 s Backoff
        $f7 = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t->modify('+100 seconds'));
        self::assertFalse($f7->allowed);
        self::assertSame(300, $f7->retryAfterSeconds);

        // 8. und 9. Fehlversuch -> Deckelung auf 900 s (kein permanenter Account-Lockout)
        $f8 = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t->modify('+410 seconds'));
        self::assertFalse($f8->allowed);
        self::assertSame(900, $f8->retryAfterSeconds);

        $f9 = $limiter->recordFailure($bucket, threshold: 5, windowSeconds: 900, now: $t->modify('+1320 seconds'));
        self::assertFalse($f9->allowed);
        self::assertSame(900, $f9->retryAfterSeconds);

        // Nach Ablauf der 900s-Sperre ist check() wieder frei (automatische Entsperrung, ASVS V6.1.1)
        $afterLock = $limiter->check($bucket, $t->modify('+2221 seconds'));
        self::assertTrue($afterLock->allowed);

        // Nach manuellem Reset (erfolgreicher Login) sofort wieder frei
        $limiter->reset($bucket);
        $afterReset = $limiter->check($bucket, $t->modify('+1325 seconds'));
        self::assertTrue($afterReset->allowed);
        self::assertSame(0, $afterReset->attempts);
    }

    public function testPruneExpiredRemovesOnlyStaleUnlockedBuckets(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $limiter = new RateLimiterService($em->getConnection());
        $oldTime = new DateTimeImmutable('2026-12-05 10:00:00', new DateTimeZone('UTC'));
        $now = new DateTimeImmutable('2026-12-07 20:00:00', new DateTimeZone('UTC'));

        $limiter->consume('stale_bucket', 10, 60, now: $oldTime);
        $limiter->consume('fresh_bucket', 10, 60, now: $now);

        $deleted = $limiter->pruneExpired(maxWindowAgeSeconds: 3600, now: $now);
        self::assertSame(1, $deleted);

        self::assertSame(0, $limiter->check('stale_bucket', $now)->attempts);
        self::assertSame(1, $limiter->check('fresh_bucket', $now)->attempts);
    }
}
