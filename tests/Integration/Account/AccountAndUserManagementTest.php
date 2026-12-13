<?php

declare(strict_types=1);

namespace App\Tests\Integration\Account;

use App\Application\Security\AuthorizationException;
use App\Application\Service\Account\AccountService;
use App\Application\Service\Account\AccountValidationException;
use App\Application\Service\Account\UserManagementService;
use App\Application\Service\Auth\FixedOrSystemClock;
use App\Application\Service\Auth\TotpService;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Integrationstests für T2.6: Konto-Selbstverwaltung, Re-Auth (< 10 Min),
 * Session-Übersicht/-Widerruf und administrative Benutzerverwaltung.
 *
 * Verifiziert OWASP ASVS 5.0.0 V6.2.2, V6.2.3, V7.4.2, V7.4.3, V7.4.5, V7.5.1, V7.5.2.
 */
final class AccountAndUserManagementTest extends TestCase
{
    public function testAccountPasswordEmailSessionsTotpDisableAndNotificationPreferences(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var AccountService $accountService */
        $accountService = $container->get(AccountService::class);

        $t0 = new DateTimeImmutable('2026-12-07 21:00:00', new DateTimeZone('UTC'));
        $alice = new User('alice', 'alice@example.test', $passwordService->hash('CorrectHorseBattery99!'), UserRole::Admin, $t0);
        $alice->enableTotp('enc-totp-secret', $t0);
        $bob = new User('bob', 'bob@example.test', $passwordService->hash('AnotherStrongPass99!'), UserRole::Viewer, $t0);
        $em->persist($alice);
        $em->persist($bob);
        $em->flush();

        $s1 = $sessionService->createSession($alice, '198.51.100.1', 'Desktop Firefox', true, $t0);
        $s2 = $sessionService->createSession($alice, '198.51.100.2', 'Mobile Safari', true, $t0);
        $bobSession = $sessionService->createSession($bob, '198.51.100.3', 'Bob Chrome', true, $t0);

        // 1. Re-Auth-Prüfung (< 10 Min, ASVS V7.5.1): nach 11 Min wird Passwortänderung verweigert
        try {
            $accountService->changePassword(
                user: $alice,
                currentSession: $s1->session,
                currentPassword: 'CorrectHorseBattery99!',
                newPassword: 'BrandNewStrongPassword#2026',
                newPasswordConfirm: 'BrandNewStrongPassword#2026',
                revokeOtherSessions: true,
                ipAddress: '198.51.100.1',
                userAgent: 'Desktop Firefox',
                now: $t0->modify('+11 minutes'),
            );
            self::fail('Passwortänderung mit abgelaufener Re-Auth (>10 Min) hätte verweigert werden müssen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // 2. Falsches aktuelles Passwort wird abgelehnt (ASVS V6.2.3)
        try {
            $accountService->changePassword(
                user: $alice,
                currentSession: $s1->session,
                currentPassword: 'WrongCurrentPassword!',
                newPassword: 'BrandNewStrongPassword#2026',
                newPasswordConfirm: 'BrandNewStrongPassword#2026',
                revokeOtherSessions: true,
                ipAddress: '198.51.100.1',
                userAgent: 'Desktop Firefox',
                now: $t0->modify('+1 minute'),
            );
            self::fail('Falsches aktuelles Passwort hätte abgelehnt werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        // 3. Schwaches neues Passwort wird abgelehnt (ASVS V6.2.2)
        try {
            $accountService->changePassword(
                user: $alice,
                currentSession: $s1->session,
                currentPassword: 'CorrectHorseBattery99!',
                newPassword: 'short',
                newPasswordConfirm: 'short',
                revokeOtherSessions: false,
                ipAddress: '198.51.100.1',
                userAgent: 'Desktop Firefox',
                now: $t0->modify('+1 minute'),
            );
            self::fail('Zu kurzes neues Passwort hätte abgelehnt werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        // 4. Erfolgreiche Passwortänderung regeneriert Session & widerruft andere eigene Sessions (ASVS V7.4.3)
        $pwResult = $accountService->changePassword(
            user: $alice,
            currentSession: $s1->session,
            currentPassword: 'CorrectHorseBattery99!',
            newPassword: 'BrandNewStrongPassword#2026',
            newPasswordConfirm: 'BrandNewStrongPassword#2026',
            revokeOtherSessions: true,
            ipAddress: '198.51.100.1',
            userAgent: 'Desktop Firefox',
            now: $t0->modify('+2 minutes'),
        );

        self::assertSame(1, $pwResult['revoked_other_sessions']);
        self::assertNotSame($s1->session->getId(), $pwResult['session']->session->getId());
        self::assertTrue($passwordService->verify('BrandNewStrongPassword#2026', $alice->getPasswordHash()));
        self::assertNull($sessionService->validateSession($s1->rawSessionToken, false, $t0->modify('+2 minutes')));
        self::assertNull($sessionService->validateSession($s2->rawSessionToken, false, $t0->modify('+2 minutes')));
        self::assertNotNull($sessionService->validateSession($pwResult['session']->rawSessionToken, false, $t0->modify('+2 minutes')));
        // Bobs Session bleibt unberührt
        self::assertNotNull($sessionService->validateSession($bobSession->rawSessionToken, false, $t0->modify('+2 minutes')));

        $activeAliceSession = $pwResult['session']->session;

        // 5. E-Mail-Änderung erfordert Re-Auth & prüft Eindeutigkeit
        try {
            $accountService->changeEmail($alice, $activeAliceSession, 'bob@example.test', '198.51.100.1', $t0->modify('+3 minutes'));
            self::fail('Bereits vergebene E-Mail hätte abgelehnt werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        $accountService->changeEmail($alice, $activeAliceSession, 'alice.new@example.test', '198.51.100.1', $t0->modify('+3 minutes'));
        self::assertSame('alice.new@example.test', $alice->getEmail());

        // 6. Eigene Sessions auflisten & widerrufen; fremde Session darf nicht über AccountService widerrufen werden (ASVS V7.5.2)
        $s3 = $sessionService->createSession($alice, '198.51.100.4', 'Tablet Edge', true, $t0->modify('+3 minutes'));
        $ownList = $accountService->listOwnActiveSessions($alice, $activeAliceSession, $t0->modify('+3 minutes'));
        self::assertCount(2, $ownList);

        try {
            $accountService->revokeOwnSession($alice, $activeAliceSession, $bobSession->session->getId(), '198.51.100.1', $t0->modify('+3 minutes'));
            self::fail('Fremde Session hätte nicht über revokeOwnSession widerrufen werden dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        self::assertTrue($accountService->revokeOwnSession($alice, $activeAliceSession, $s3->session->getId(), '198.51.100.1', $t0->modify('+3 minutes')));
        self::assertNull($sessionService->validateSession($s3->rawSessionToken, false, $t0->modify('+3 minutes')));

        // 7. TOTP deaktivieren: ohne Passkey verweigert (Schutz vor letztem MFA-Faktor), mit Passkey erlaubt
        try {
            $accountService->disableTotp($alice, $activeAliceSession, false, '198.51.100.1', $t0->modify('+4 minutes'));
            self::fail('TOTP-Deaktivierung ohne Passkey hätte verweigert werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        $passkey = new UserPasskey($alice, 'cred-id-1', '{}', 'YubiKey 5C', 1, $t0->modify('+4 minutes'));
        $em->persist($passkey);
        $em->flush();

        $s4 = $sessionService->createSession($alice, '198.51.100.5', 'Extra Tab', true, $t0->modify('+4 minutes'));
        $revokedAfterTotpDisable = $accountService->disableTotp($alice, $activeAliceSession, true, '198.51.100.1', $t0->modify('+5 minutes'));
        self::assertFalse($alice->isTotpEnabled());
        self::assertSame(1, $revokedAfterTotpDisable);
        self::assertNull($sessionService->validateSession($s4->rawSessionToken, false, $t0->modify('+5 minutes')));

        // 8. Benachrichtigungspräferenzen (Quiet Hours + Daily Digest)
        try {
            $accountService->updateNotificationPreferences($alice, true, '25:99', '07:00', 'Invalid/Zone', true, $t0->modify('+5 minutes'));
            self::fail('Ungültige Quiet Hours / Zeitzone hätten abgelehnt werden müssen.');
        } catch (AccountValidationException $exception) {
            self::assertGreaterThanOrEqual(2, count($exception->getErrors()));
        }

        $accountService->updateNotificationPreferences($alice, true, '22:00', '07:00', 'Europe/Vienna', true, $t0->modify('+5 minutes'));
        self::assertTrue($alice->isQuietHoursEnabled());
        self::assertSame('22:00', $alice->getQuietHoursStart());
        self::assertSame('07:00', $alice->getQuietHoursEnd());
        self::assertSame('Europe/Vienna', $alice->getQuietHoursTz());
        self::assertTrue($alice->isDailyDigestEnabled());
    }

    public function testHttpReauthMiddlewareBlocksStaleSessionAndReauthEndpointUnblocksIt(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var Connection $connection */
        $connection = $container->get(Connection::class);
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var TotpService $totpService */
        $totpService = $container->get(TotpService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('InitialSecurePass#2026'), UserRole::Admin, $now);
        $em->persist($admin);
        $em->flush();

        // TOTP regulär für den Admin aktivieren (vergangener Time-Slice, damit aktueller Live-Code bei /reauth nutzbar ist)
        $provisioning = $totpService->generateProvisioningData($admin, 'Heartbeat Monitoring', $now);
        $setupTime = $now->modify('-60 seconds');
        $setupTotp = TOTP::createFromSecret($provisioning->secret, new FixedOrSystemClock($setupTime));
        $setupTotp->setPeriod(TotpService::PERIOD_SECONDS);
        $setupTotp->setDigits(TotpService::DIGITS);
        $setupTotp->setDigest('sha1');
        self::assertTrue($totpService->enableForUser($admin, $provisioning->secret, $setupTotp->now(), $setupTime));

        // Zwei Sessions erstellen; Session 1 wird künstlich auf > 10 Min seit Re-Auth zurückdatiert
        $s1 = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit Client', true, $now);
        $s2 = $sessionService->createSession($admin, '127.0.0.2', 'Other Device', true, $now);

        $staleTime = $now->modify('-15 minutes')->format('Y-m-d H:i:s');
        $connection->executeStatement(
            'UPDATE user_sessions SET reauthenticated_at = :ts WHERE id = :id',
            ['ts' => $staleTime, 'id' => $s1->session->getId()],
        );
        $em->clear();

        $factory = new ServerRequestFactory();

        // 1. POST /account/password mit abgelaufener Re-Auth -> 403 + X-Reauth-Required: 1 (ASVS V7.5.1)
        $blockedRequest = $factory->createServerRequest('POST', 'https://ops.example.test/account/password', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $s1->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $s1->rawSessionToken])
            ->withParsedBody([
                'current_password' => 'InitialSecurePass#2026',
                'new_password' => 'RotatedSecurePass#2026',
                'new_password_confirm' => 'RotatedSecurePass#2026',
                'revoke_other_sessions' => '1',
            ]);

        $blockedResponse = $app->handle($blockedRequest);
        self::assertSame(403, $blockedResponse->getStatusCode());
        self::assertSame('1', $blockedResponse->getHeaderLine('X-Reauth-Required'));

        // 2. GET /reauth rendert HTML-Formular (200)
        $reauthGet = $factory->createServerRequest('GET', 'https://ops.example.test/reauth?return=%2Faccount%2Fsessions', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $s1->rawSessionToken]);

        $reauthGetResponse = $app->handle($reauthGet);
        self::assertSame(200, $reauthGetResponse->getStatusCode());
        $reauthHtml = (string) $reauthGetResponse->getBody();
        self::assertStringContainsString('Identität bestätigen', $reauthHtml);
        self::assertStringContainsString('for="totp">Authenticator-Code (TOTP)</label>', $reauthHtml);
        self::assertStringContainsString('id="totp"', $reauthHtml);
        self::assertStringContainsString('name="totp"', $reauthHtml);
        self::assertStringContainsString('autocomplete="one-time-code"', $reauthHtml);
        self::assertStringContainsString('inputmode="numeric"', $reauthHtml);
        self::assertStringContainsString('placeholder="123456"', $reauthHtml);

        // 3. POST /reauth mit gültigem Passwort + aktuellem TOTP-Code (Feld 'totp') -> 302 + neues Session-Cookie
        $liveTotp = TOTP::createFromSecret($provisioning->secret, new FixedOrSystemClock(new DateTimeImmutable('now', new DateTimeZone('UTC'))));
        $liveTotp->setPeriod(TotpService::PERIOD_SECONDS);
        $liveTotp->setDigits(TotpService::DIGITS);
        $liveTotp->setDigest('sha1');

        $reauthPost = $factory->createServerRequest('POST', 'https://ops.example.test/reauth', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $s1->rawSessionToken])
            ->withParsedBody([
                '_csrf' => $s1->session->getCsrfToken(),
                'password' => 'InitialSecurePass#2026',
                'totp' => $liveTotp->now(),
                'return' => '/account/sessions',
            ]);

        $reauthPostResponse = $app->handle($reauthPost);
        self::assertSame(302, $reauthPostResponse->getStatusCode());
        self::assertSame('/account/sessions', $reauthPostResponse->getHeaderLine('Location'));

        $freshRawToken = $this->extractCookieValue(array_values($reauthPostResponse->getHeader('Set-Cookie')), CookieHelper::PROD_SESSION_COOKIE);
        self::assertNotNull($freshRawToken);
        self::assertNotSame($s1->rawSessionToken, $freshRawToken);

        $freshSession = $sessionService->validateSession($freshRawToken);
        self::assertNotNull($freshSession);

        // 4. Nun klappt POST /account/password (200) und widerruft Session 2
        $allowedRequest = $factory->createServerRequest('POST', 'https://ops.example.test/account/password', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $freshSession->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $freshRawToken])
            ->withParsedBody([
                'current_password' => 'InitialSecurePass#2026',
                'new_password' => 'RotatedSecurePass#2026',
                'new_password_confirm' => 'RotatedSecurePass#2026',
                'revoke_other_sessions' => '1',
            ]);

        $allowedResponse = $app->handle($allowedRequest);
        self::assertSame(200, $allowedResponse->getStatusCode());
        /** @var mixed $payload */
        $payload = json_decode((string) $allowedResponse->getBody(), true);
        self::assertIsArray($payload);
        self::assertSame('password_changed', $payload['status']);
        self::assertSame(1, $payload['revoked_other_sessions']);
        self::assertNull($sessionService->validateSession($s2->rawSessionToken));
    }

    public function testAdminUserManagementDeactivationTerminatesSessionsLastAdminGuardAndGlobalRevoke(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var UserManagementService $userMgmt */
        $userMgmt = $container->get(UserManagementService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $loc1 = new Location('Wien RZ1', bin2hex(random_bytes(16)), $now);
        $loc2 = new Location('Graz RZ2', bin2hex(random_bytes(16)), $now);
        $em->persist($loc1);
        $em->persist($loc2);

        $admin1 = new User('admin1', 'admin1@example.test', $passwordService->hash('AdminOneSecret#2026'), UserRole::Admin, $now);
        $admin1->setMustSetupMfa(false, $now);
        $em->persist($admin1);
        $em->flush();

        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        $admin1Id = $admin1->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);
        self::assertNotNull($admin1Id);

        // 1. Schutz des letzten aktiven Administrators: Herabstufung, Deaktivierung & Löschung werden verweigert
        try {
            $userMgmt->updateUser($admin1, $admin1Id, 'admin1@example.test', UserRole::Viewer, true, [], '127.0.0.1', $now);
            self::fail('Herabstufung des letzten aktiven Admins hätte verweigert werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        try {
            $userMgmt->deactivateUser($admin1, $admin1Id, '127.0.0.1', $now);
            self::fail('Deaktivierung des letzten aktiven Admins hätte verweigert werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        try {
            $userMgmt->deleteUser($admin1, $admin1Id, '127.0.0.1', $now);
            self::fail('Löschung des letzten aktiven Admins hätte verweigert werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        // 2. Admin legt Viewer mit Standort-Zuweisung (`user_locations`) an
        $viewer = $userMgmt->createUser(
            actor: $admin1,
            username: 'viewer1',
            email: 'viewer1@example.test',
            initialPassword: 'ViewerOneSecret#2026',
            role: UserRole::Viewer,
            locationIds: [$loc1Id],
            ipAddress: '127.0.0.1',
            now: $now,
        );
        $viewerId = $viewer->getId();
        self::assertNotNull($viewerId);
        self::assertTrue($viewer->mustSetupMfa());
        self::assertCount(1, $viewer->getLocations());
        // MFA-Onboarding für Viewer als abgeschlossen markieren, um gezielt RBAC (`RequireAdminMiddleware`) zu prüfen
        $viewer->setMustSetupMfa(false, $now);
        $em->flush();

        // 3. Viewer darf keine Admin-Endpunkte nutzen (Service + HTTP 403)
        try {
            $userMgmt->listUsers($viewer, '127.0.0.1');
            self::fail('Viewer hätte keinen Zugriff auf listUsers erhalten dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        $adminSession = $sessionService->createSession($admin1, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession1 = $sessionService->createSession($viewer, '198.51.100.20', 'Viewer Browser 1', true, $now);
        $viewerSession2 = $sessionService->createSession($viewer, '198.51.100.21', 'Viewer Browser 2', true, $now);

        $factory = new ServerRequestFactory();

        // Viewer ruft GET /admin/users auf -> 403 Forbidden
        $viewerAdminReq = $factory->createServerRequest('GET', 'https://ops.example.test/admin/users', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession1->rawSessionToken]);
        $viewerAdminRes = $app->handle($viewerAdminReq);
        self::assertSame(403, $viewerAdminRes->getStatusCode());

        // 4. Admin ruft GET /admin/users auf -> 200 und niemals password_hash / totp_secret_enc (ASVS V15.3.1)
        $adminListReq = $factory->createServerRequest('GET', 'https://ops.example.test/admin/users', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $adminListRes = $app->handle($adminListReq);
        self::assertSame(200, $adminListRes->getStatusCode());
        $listBody = (string) $adminListRes->getBody();
        self::assertStringNotContainsString('password_hash', $listBody);
        self::assertStringNotContainsString('totp_secret', $listBody);
        self::assertStringContainsString('viewer1', $listBody);

        // 5. Deaktivierung beendet alle aktiven Sessions des Benutzers SOFORT (ASVS V7.4.2)
        $deactivateReq = $factory->createServerRequest('POST', 'https://ops.example.test/admin/users/' . $viewerId . '/deactivate', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $deactivateRes = $app->handle($deactivateReq);
        self::assertSame(200, $deactivateRes->getStatusCode());
        /** @var mixed $deactivateJson */
        $deactivateJson = json_decode((string) $deactivateRes->getBody(), true);
        self::assertIsArray($deactivateJson);
        self::assertSame('deactivated', $deactivateJson['status']);
        self::assertSame(2, $deactivateJson['revoked_sessions']);

        // Beide Sessions des deaktivierten Viewers sind sofort ungültig!
        self::assertNull($sessionService->validateSession($viewerSession1->rawSessionToken));
        self::assertNull($sessionService->validateSession($viewerSession2->rawSessionToken));

        // 6. Zweiten Admin anlegen -> dann kann der zweite Admin herabgestuft/gelöscht werden, Selbstlöschung bleibt verboten
        $admin2 = $userMgmt->createUser(
            actor: $admin1,
            username: 'admin2',
            email: 'admin2@example.test',
            initialPassword: 'AdminTwoSecret#2026',
            role: UserRole::Admin,
            locationIds: [$loc2Id],
            ipAddress: '127.0.0.1',
            now: $now,
        );
        $admin2Id = $admin2->getId();
        self::assertNotNull($admin2Id);

        // Selbstlöschung von admin1 bleibt auch bei 2 aktiven Admins verboten!
        try {
            $userMgmt->deleteUser($admin1, $admin1Id, '127.0.0.1', $now);
            self::fail('Selbstlöschung hätte verweigert werden müssen.');
        } catch (AccountValidationException) {
            // Erwartet
        }

        $admin2Session = $sessionService->createSession($admin2, '198.51.100.30', 'Admin2 Browser', true, $now);

        // 7. Globaler Session-Widerruf via HTTP POST /admin/sessions/revoke-all (ASVS V7.4.5: widerruft ALLE Sessions global)
        $globalRevokeReq = $factory->createServerRequest('POST', 'https://ops.example.test/admin/sessions/revoke-all', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $globalRevokeRes = $app->handle($globalRevokeReq);
        self::assertSame(200, $globalRevokeRes->getStatusCode());
        /** @var mixed $globalJson */
        $globalJson = json_decode((string) $globalRevokeRes->getBody(), true);
        self::assertIsArray($globalJson);
        self::assertSame('revoked_all_global', $globalJson['status']);
        self::assertSame(2, $globalJson['revoked_sessions']);

        // Sämtliche aktiven Sessions (inkl. Admin2 und Admin1) wurden global widerrufen!
        self::assertNull($sessionService->validateSession($admin2Session->rawSessionToken));
        self::assertNull($sessionService->validateSession($adminSession->rawSessionToken));

        // 8. Admin2 darf nun herabgestuft und anschließend gelöscht werden (weil admin1 aktiver Admin bleibt)
        $updatedAdmin2 = $userMgmt->updateUser($admin1, $admin2Id, 'admin2@example.test', UserRole::Viewer, true, [$loc1Id, $loc2Id], '127.0.0.1', $now);
        self::assertSame(UserRole::Viewer, $updatedAdmin2->getRole());
        self::assertCount(2, $updatedAdmin2->getLocations());

        $userMgmt->deleteUser($admin1, $admin2Id, '127.0.0.1', $now);
        self::assertNull($em->find(User::class, $admin2Id));
    }

    /**
     * @param list<string> $setCookieHeaders
     */
    private function extractCookieValue(array $setCookieHeaders, string $cookieName): ?string
    {
        $prefix = $cookieName . '=';
        foreach ($setCookieHeaders as $header) {
            if (str_starts_with($header, $prefix)) {
                $rest = substr($header, strlen($prefix));
                $parts = explode(';', $rest, 2);

                return urldecode($parts[0]);
            }
        }

        return null;
    }
}
