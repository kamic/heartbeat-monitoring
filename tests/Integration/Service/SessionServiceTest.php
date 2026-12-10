<?php

declare(strict_types=1);

namespace App\Tests\Integration\Service;

use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/**
 * Deterministische Integrationstests für `SessionService` (T2.1 / ASVS V7.1–V7.5).
 */
final class SessionServiceTest extends TestCase
{
    private EntityManagerInterface $em;
    private SessionService $sessionService;
    private User $user;

    protected function setUp(): void
    {
        $this->em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x11", 32));
        $settings = new SettingsService($this->em, $crypto);
        $auditLogger = new AuditLogger($this->em->getConnection(), new Logger('session-test', [new TestHandler()]));

        $this->sessionService = new SessionService(
            entityManager: $this->em,
            tokenGenerator: new TokenGenerator(),
            crypto: $crypto,
            settings: $settings,
            auditLogger: $auditLogger,
        );

        $this->user = new User('alice', 'alice@example.test', '$argon2id$dummy', UserRole::Admin);
        $this->em->persist($this->user);
        $this->em->flush();
    }

    public function testCreateSessionStoresOnlySha256HashAndValidatesWithinTimeouts(): void
    {
        $t0 = new DateTimeImmutable('2026-12-07 10:00:00', new DateTimeZone('UTC'));
        $created = $this->sessionService->createSession($this->user, '198.51.100.10', 'TestBrowser/1.0', true, $t0);

        // 256-Bit CSPRNG-Roh-Token (64 Hex-Zeichen), in DB ausschließlich SHA-256-Hash (ASVS V7.2.3)
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $created->rawSessionToken);
        self::assertSame(hash('sha256', $created->rawSessionToken), $created->session->getId());
        self::assertNotSame($created->rawSessionToken, $created->session->getId());
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $created->session->getCsrfToken());

        // Innerhalb von 29 Minuten gültig -> Inaktivitätsfenster verschiebt sich
        $validAt29 = $this->sessionService->validateSession($created->rawSessionToken, true, $t0->modify('+29 minutes'));
        self::assertInstanceOf(UserSession::class, $validAt29);
        self::assertSame('2026-12-07 10:29:00', $validAt29->getLastActivityAt()->format('Y-m-d H:i:s'));

        // Weitere 25 Minuten später (10:54) noch gültig dank Aktivität um 10:29
        $validAt54 = $this->sessionService->validateSession($created->rawSessionToken, true, $t0->modify('+54 minutes'));
        self::assertInstanceOf(UserSession::class, $validAt54);

        // 31 Minuten Inaktivität nach 10:54 (11:25) -> Inaktivitäts-Timeout greift (ASVS V7.3.1)
        $expiredIdle = $this->sessionService->validateSession($created->rawSessionToken, true, $t0->modify('+85 minutes'));
        self::assertNull($expiredIdle);

        // Session wurde serverseitig widerrufen (ASVS V7.4.1)
        $this->em->clear();
        $reloaded = $this->em->find(UserSession::class, $created->session->getId());
        self::assertInstanceOf(UserSession::class, $reloaded);
        self::assertTrue($reloaded->isRevoked());
    }

    public function testAbsoluteTimeoutEnforces12HourMaximumRegardlessOfActivity(): void
    {
        $t0 = new DateTimeImmutable('2026-12-07 08:00:00', new DateTimeZone('UTC'));
        $created = $this->sessionService->createSession($this->user, '198.51.100.11', 'TestBrowser/1.0', true, $t0);

        // Laufende Aktivität bis 11h 50m -> bleibt gültig
        for ($minutes = 20; $minutes <= 710; $minutes += 20) {
            $res = $this->sessionService->validateSession($created->rawSessionToken, true, $t0->modify('+' . $minutes . ' minutes'));
            self::assertInstanceOf(UserSession::class, $res);
        }

        // Nach 12h 01m -> Absolutes Maximum überschritten (ASVS V7.3.2)
        $expiredAbs = $this->sessionService->validateSession($created->rawSessionToken, true, $t0->modify('+12 hours +1 minute'));
        self::assertNull($expiredAbs);
    }

    public function testSixthConcurrentSessionEvictsOldestSessionAndAuditsEvent(): void
    {
        $t0 = new DateTimeImmutable('2026-12-07 12:00:00', new DateTimeZone('UTC'));
        $createdSessions = [];

        // 5 parallele Sessions erstellen -> alle 5 bleiben aktiv
        for ($i = 1; $i <= 5; $i++) {
            $createdSessions[$i] = $this->sessionService->createSession(
                $this->user,
                '198.51.100.' . $i,
                'Browser ' . $i,
                true,
                $t0->modify('+' . $i . ' seconds'),
            );
        }

        self::assertCount(5, $this->sessionService->listActiveForUser($this->user, $t0->modify('+10 seconds')));

        // 6. Session erstellen -> Session #1 (älteste) muss verdrängt werden (ASVS V7.1.2)
        $createdSessions[6] = $this->sessionService->createSession(
            $this->user,
            '198.51.100.6',
            'Browser 6',
            true,
            $t0->modify('+11 seconds'),
        );

        $checkTime = $t0->modify('+12 seconds');
        self::assertCount(5, $this->sessionService->listActiveForUser($this->user, $checkTime));
        self::assertNull($this->sessionService->validateSession($createdSessions[1]->rawSessionToken, false, $checkTime));

        for ($i = 2; $i <= 6; $i++) {
            self::assertInstanceOf(
                UserSession::class,
                $this->sessionService->validateSession($createdSessions[$i]->rawSessionToken, false, $checkTime),
            );
        }

        // Audit-Ereignis zur Verdrängung wurde geschrieben
        $auditRows = $this->em->getRepository(AuditLog::class)->findBy(['eventType' => 'session.evicted_max_concurrent']);
        self::assertCount(1, $auditRows);
    }

    public function testRegenerateSessionInvalidatesOldTokenAndIssuesFreshTokens(): void
    {
        $t0 = new DateTimeImmutable('2026-12-07 14:00:00', new DateTimeZone('UTC'));
        $first = $this->sessionService->createSession($this->user, '198.51.100.1', 'UA', false, $t0);

        self::assertFalse($this->sessionService->isRecentlyAuthenticated($first->session, 600, $t0));

        $regenerated = $this->sessionService->regenerateSession($first->session, '198.51.100.1', 'UA', true, $t0->modify('+1 minute'));

        self::assertNotSame($first->rawSessionToken, $regenerated->rawSessionToken);
        self::assertNotSame($first->session->getCsrfToken(), $regenerated->session->getCsrfToken());
        self::assertNull($this->sessionService->validateSession($first->rawSessionToken, false, $t0->modify('+2 minutes')));
        self::assertInstanceOf(UserSession::class, $this->sessionService->validateSession($regenerated->rawSessionToken, false, $t0->modify('+2 minutes')));

        // Re-Auth-Fenster (< 10 Min = true, nach 11 Min = false, ASVS V7.5.1)
        self::assertTrue($this->sessionService->isRecentlyAuthenticated($regenerated->session, 600, $t0->modify('+5 minutes')));
        self::assertFalse($this->sessionService->isRecentlyAuthenticated($regenerated->session, 600, $t0->modify('+12 minutes')));
    }

    public function testLogoutRevocationRevokeAllAndDeactivatedUserHandling(): void
    {
        $t0 = new DateTimeImmutable('2026-12-07 16:00:00', new DateTimeZone('UTC'));
        $s1 = $this->sessionService->createSession($this->user, '198.51.100.1', 'Device 1', true, $t0);
        $s2 = $this->sessionService->createSession($this->user, '198.51.100.2', 'Device 2', true, $t0->modify('+1 second'));
        $s3 = $this->sessionService->createSession($this->user, '198.51.100.3', 'Device 3', true, $t0->modify('+2 seconds'));

        // Einzel-Logout (s1)
        $this->sessionService->revokeSession($s1->session, $this->user->getId(), '198.51.100.1', 'logout', $t0->modify('+5 seconds'));
        self::assertNull($this->sessionService->validateSession($s1->rawSessionToken, false, $t0->modify('+6 seconds')));

        // Alle anderen Sessions außer s2 widerrufen (ASVS V7.4.3)
        $revokedOthers = $this->sessionService->revokeAllForUser($this->user, $s2->session->getId(), $this->user->getId(), '198.51.100.2', 'password_change', $t0->modify('+10 seconds'));
        self::assertSame(1, $revokedOthers);
        self::assertNull($this->sessionService->validateSession($s3->rawSessionToken, false, $t0->modify('+11 seconds')));
        self::assertInstanceOf(UserSession::class, $this->sessionService->validateSession($s2->rawSessionToken, false, $t0->modify('+11 seconds')));

        // Benutzerkonto deaktivieren -> verbleibende Session sofort ungültig & keine neue Session möglich (ASVS V7.4.2)
        $this->user->setActive(false);
        $this->em->flush();

        self::assertNull($this->sessionService->validateSession($s2->rawSessionToken, false, $t0->modify('+12 seconds')));

        $this->expectException(RuntimeException::class);
        $this->sessionService->createSession($this->user, '198.51.100.2', 'Device 2', true, $t0->modify('+13 seconds'));
    }

    public function testRevokeAllGlobalAndPruneExpired(): void
    {
        $t0 = new DateTimeImmutable('2026-12-01 10:00:00', new DateTimeZone('UTC'));
        $otherUser = new User('bob', 'bob@example.test', '$argon2id$dummy', UserRole::Viewer);
        $this->em->persist($otherUser);
        $this->em->flush();

        $s1 = $this->sessionService->createSession($this->user, '198.51.100.1', 'UA1', true, $t0);
        $s2 = $this->sessionService->createSession($otherUser, '198.51.100.2', 'UA2', true, $t0);

        $revoked = $this->sessionService->revokeAllGlobal($this->user->getId(), '198.51.100.1', $t0->modify('+5 minutes'));
        self::assertSame(2, $revoked);
        self::assertNull($this->sessionService->validateSession($s1->rawSessionToken, false, $t0->modify('+6 minutes')));
        self::assertNull($this->sessionService->validateSession($s2->rawSessionToken, false, $t0->modify('+6 minutes')));

        // 10 Tage später -> Pruning entfernt beide widerrufenen Sessions
        $pruned = $this->sessionService->pruneExpired(retainDays: 7, now: $t0->modify('+10 days'));
        self::assertSame(2, $pruned);
    }

    public function testEntityManagerFactoryEnforcesUtcTimezoneSoSessionsDoNotExpireImmediately(): void
    {
        $previousTz = date_default_timezone_get();
        date_default_timezone_set('Europe/Vienna');

        try {
            // Simuliert World4You (PHP default timezone Europe/Vienna): EntityManagerFactory muss auf UTC umstellen (B-006).
            $em = TestDatabaseFactory::createMigratedEntityManager();
            self::assertSame('UTC', date_default_timezone_get());

            $crypto = new CryptoService(str_repeat("\x11", 32));
            $settings = new SettingsService($em, $crypto);
            $auditLogger = new AuditLogger($em->getConnection(), new Logger('tz-test', [new TestHandler()]));
            $service = new SessionService($em, new TokenGenerator(), $crypto, $settings, $auditLogger);

            $user = new User('vienna-admin', 'vienna@example.test', '$argon2id$dummy', UserRole::Admin);
            $em->persist($user);
            $em->flush();

            $t0 = new DateTimeImmutable('2026-12-10 22:30:00', new DateTimeZone('UTC'));
            $created = $service->createSession($user, '198.51.100.10', 'TestBrowser/1.0', true, $t0);

            // EntityManager leeren, damit Doctrine den DATETIME-Wert frisch aus der DB hydratisiert.
            $em->clear();

            $validated = $service->validateSession($created->rawSessionToken, true, $t0->modify('+5 seconds'));
            self::assertInstanceOf(UserSession::class, $validated);
            self::assertSame('2026-12-10 22:30:05', $validated->getLastActivityAt()->format('Y-m-d H:i:s'));
        } finally {
            date_default_timezone_set($previousTz);
        }
    }
}
