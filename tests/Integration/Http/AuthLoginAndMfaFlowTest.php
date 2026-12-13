<?php

declare(strict_types=1);

namespace App\Tests\Integration\Http;

use App\Application\Service\Auth\AuthResult;
use App\Application\Service\Auth\AuthService;
use App\Application\Service\Auth\FixedOrSystemClock;
use App\Application\Service\Auth\RecoveryCodeService;
use App\Application\Service\Auth\TotpService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * End-to-End-HTTP- & Service-Tests für Login, MFA-Onboarding, TOTP-Replay, Recovery-Codes & Brute-Force-429 (T2.4).
 *
 * Verifiziert OWASP ASVS 5.0.0 V6.3.1, V6.3.3, V6.4.1, V6.4.2 und V6.5.1–V6.5.5.
 */
final class AuthLoginAndMfaFlowTest extends TestCase
{
    public function testEndToEndOnboardingTotpLoginRecoveryCodeAndBruteForce429(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $passphrase = 'waldwanderung-kaffeepause-alpen-2026!';
        $user = new User('alice', 'alice@example.test', $passwordService->hash($passphrase), UserRole::Admin);
        $user->setMustSetupMfa(true);
        $em->persist($user);
        $em->flush();

        $factory = new ServerRequestFactory();

        // 1. GET /login liefert Pre-Login-CSRF-Cookie
        $loginGet = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/login'));
        self::assertSame(200, $loginGet->getStatusCode());
        $csrfCookie = $this->extractCookieValue($loginGet->getHeader('Set-Cookie'), '__Host-hb_csrf');
        self::assertNotNull($csrfCookie);

        // 2. Erst-Login per Benutzername + Passwort -> zwingendes MFA-Onboarding (/mfa/setup)
        $firstLogin = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'identifier' => 'Alice',
                    'password' => $passphrase,
                ]),
        );
        self::assertSame(200, $firstLogin->getStatusCode());
        /** @var mixed $firstLoginJson */
        $firstLoginJson = json_decode((string) $firstLogin->getBody(), true);
        self::assertIsArray($firstLoginJson);
        self::assertSame('mfa_onboarding_required', $firstLoginJson['status']);

        $onboardingSessionCookie = $this->extractCookieValue($firstLogin->getHeader('Set-Cookie'), '__Host-hb_session');
        self::assertNotNull($onboardingSessionCookie);

        // 3a. GET /mfa/setup (HTML) nutzt universelle TOTP-Passwortmanager-Attribute
        $mfaSetupHtml = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/mfa/setup')
                ->withCookieParams(['__Host-hb_session' => $onboardingSessionCookie]),
        );
        self::assertSame(200, $mfaSetupHtml->getStatusCode());
        $setupHtmlBody = (string) $mfaSetupHtml->getBody();
        self::assertStringContainsString('for="totp">Authenticator-Code (TOTP)</label>', $setupHtmlBody);
        self::assertStringContainsString('id="totp"', $setupHtmlBody);
        self::assertStringContainsString('name="totp"', $setupHtmlBody);
        self::assertStringContainsString('autocomplete="one-time-code"', $setupHtmlBody);
        self::assertStringContainsString('inputmode="numeric"', $setupHtmlBody);
        self::assertStringContainsString('placeholder="123456"', $setupHtmlBody);

        // 3b. GET /mfa/setup liefert TOTP-Secret + lokalen SVG-QR-Code + verschlüsseltes Setup-Cookie
        $mfaSetupGet = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/mfa/setup')
                ->withCookieParams(['__Host-hb_session' => $onboardingSessionCookie])
                ->withHeader('Accept', 'application/json'),
        );
        self::assertSame(200, $mfaSetupGet->getStatusCode());
        /** @var mixed $setupData */
        $setupData = json_decode((string) $mfaSetupGet->getBody(), true);
        self::assertIsArray($setupData);
        self::assertIsString($setupData['secret']);
        self::assertIsString($setupData['qr_code_data_uri']);
        self::assertStringStartsWith('data:image/svg+xml;base64,', $setupData['qr_code_data_uri']);

        $totpSetupCookie = $this->extractCookieValue($mfaSetupGet->getHeader('Set-Cookie'), '__Host-hb_totp_setup');
        self::assertNotNull($totpSetupCookie);

        // 4. POST /mfa/setup/totp mit gültigem 6-stelligem Code aktiviert TOTP, erzeugt 10 Recovery-Codes & regeneriert Session
        $sessionCsrf = $this->fetchActiveSessionCsrf($em, $onboardingSessionCookie);
        $totpSecret = $setupData['secret'];
        if ($totpSecret === '') {
            self::fail('TOTP-Secret darf nicht leer sein.');
        }
        $liveCode = TOTP::createFromSecret($totpSecret, new FixedOrSystemClock())->now();

        $mfaComplete = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/mfa/setup/totp', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams([
                    '__Host-hb_session' => $onboardingSessionCookie,
                    '__Host-hb_totp_setup' => $totpSetupCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $sessionCsrf)
                ->withParsedBody(['code' => $liveCode]),
        );
        self::assertSame(200, $mfaComplete->getStatusCode());

        /** @var mixed $completeJson */
        $completeJson = json_decode((string) $mfaComplete->getBody(), true);
        self::assertIsArray($completeJson);
        self::assertSame('totp_enabled', $completeJson['status']);
        self::assertIsArray($completeJson['recovery_codes']);
        self::assertCount(10, $completeJson['recovery_codes']);

        // Session-ID wurde nach MFA-Einrichtung regeneriert (ASVS V7.2.4)
        $regeneratedSessionCookie = $this->extractCookieValue($mfaComplete->getHeader('Set-Cookie'), '__Host-hb_session');
        self::assertNotNull($regeneratedSessionCookie);
        self::assertNotSame($onboardingSessionCookie, $regeneratedSessionCookie);

        // 5. Logout mit neuer Session -> Clear-Site-Data + serverseitige Invalidierung
        $newSessionCsrf = $this->fetchActiveSessionCsrf($em, $regeneratedSessionCookie);
        $logoutRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/logout', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams(['__Host-hb_session' => $regeneratedSessionCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $newSessionCsrf),
        );
        self::assertSame(200, $logoutRes->getStatusCode());
        self::assertSame('"cache", "cookies", "storage"', $logoutRes->getHeaderLine('Clear-Site-Data'));

        // 6. Login per E-Mail + Passwort -> verlangt nun 2. Faktor (mfa_required, noch KEIN Session-Cookie!)
        $secondLogin = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'identifier' => 'ALICE@example.test',
                    'password' => $passphrase,
                ]),
        );
        self::assertSame(200, $secondLogin->getStatusCode());
        /** @var mixed $secondLoginJson */
        $secondLoginJson = json_decode((string) $secondLogin->getBody(), true);
        self::assertIsArray($secondLoginJson);
        self::assertSame('mfa_required', $secondLoginJson['status']);

        $pendingMfaCookie = $this->extractCookieValue($secondLogin->getHeader('Set-Cookie'), '__Host-hb_mfa_pending');
        self::assertNotNull($pendingMfaCookie);
        self::assertNull($this->extractCookieValue($secondLogin->getHeader('Set-Cookie'), '__Host-hb_session'));

        // 6b. GET /login/mfa (HTML) trennt reines TOTP-Feld (Bitwarden/Passwortmanager-konform) & <details>-Recovery-Formular
        $mfaVerifyHtml = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/login/mfa', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams([
                    '__Host-hb_csrf' => $csrfCookie,
                    '__Host-hb_mfa_pending' => $pendingMfaCookie,
                ]),
        );
        self::assertSame(200, $mfaVerifyHtml->getStatusCode());
        $mfaHtmlBody = (string) $mfaVerifyHtml->getBody();
        self::assertStringContainsString('<label class="form-label" for="totp">Authenticator-Code (TOTP)</label>', $mfaHtmlBody);
        self::assertStringContainsString('id="totp"', $mfaHtmlBody);
        self::assertStringContainsString('name="totp"', $mfaHtmlBody);
        self::assertStringContainsString('inputmode="numeric"', $mfaHtmlBody);
        self::assertStringContainsString('autocomplete="one-time-code"', $mfaHtmlBody);
        self::assertStringContainsString('placeholder="123456"', $mfaHtmlBody);
        self::assertStringContainsString('autofocus', $mfaHtmlBody);
        self::assertStringContainsString('<details class="inline-details section-spacer">', $mfaHtmlBody);
        self::assertStringContainsString('id="recovery_code"', $mfaHtmlBody);
        self::assertStringContainsString('name="recovery_code"', $mfaHtmlBody);
        self::assertStringContainsString('autocomplete="off"', $mfaHtmlBody);

        // 6c. Fehlgeschlagener recovery_code-HTML-POST öffnet den <details>-Bereich automatisch erneut
        $mfaRecoveryInvalidHtml = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login/mfa', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams([
                    '__Host-hb_csrf' => $csrfCookie,
                    '__Host-hb_mfa_pending' => $pendingMfaCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'recovery_code' => 'WRONG-12345',
                ]),
        );
        self::assertSame(401, $mfaRecoveryInvalidHtml->getStatusCode());
        self::assertStringContainsString('<details class="inline-details section-spacer" open>', (string) $mfaRecoveryInvalidHtml->getBody());

        // 7. MFA mit Recovery-Code #1 (über neues Feld recovery_code): 1. Mal OK -> 2. Mal abgelehnt (401)!
        $recoveryCode = is_string($completeJson['recovery_codes'][0] ?? null) ? $completeJson['recovery_codes'][0] : '';
        self::assertNotSame('', $recoveryCode);

        $mfaRecoveryOk = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login/mfa', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams([
                    '__Host-hb_csrf' => $csrfCookie,
                    '__Host-hb_mfa_pending' => $pendingMfaCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'recovery_code' => $recoveryCode,
                ]),
        );
        self::assertSame(200, $mfaRecoveryOk->getStatusCode());
        /** @var mixed $mfaOkJson */
        $mfaOkJson = json_decode((string) $mfaRecoveryOk->getBody(), true);
        self::assertIsArray($mfaOkJson);
        self::assertSame('password+recovery_code', $mfaOkJson['factor']);
        self::assertNotNull($this->extractCookieValue($mfaRecoveryOk->getHeader('Set-Cookie'), '__Host-hb_session'));

        // 2. Verwendung desselben Recovery-Codes -> 401 abgelehnt!
        $mfaRecoveryReplay = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login/mfa', ['REMOTE_ADDR' => '198.51.100.10'])
                ->withCookieParams([
                    '__Host-hb_csrf' => $csrfCookie,
                    '__Host-hb_mfa_pending' => $pendingMfaCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'code' => $recoveryCode,
                ]),
        );
        self::assertSame(401, $mfaRecoveryReplay->getStatusCode());

        // 8. Brute-Force-Schutz: 5 falsche Passwort-Versuche von neuer IP lösen HTTP 429 + Retry-After aus!
        $bruteIp = '203.0.113.99';
        for ($attempt = 1; $attempt <= 4; $attempt++) {
            $failRes = $app->handle(
                $factory->createServerRequest('POST', 'https://ops.example.test/login', ['REMOTE_ADDR' => $bruteIp])
                    ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                    ->withHeader('Sec-Fetch-Site', 'same-origin')
                    ->withHeader('Origin', 'https://ops.example.test')
                    ->withHeader('Accept', 'application/json')
                    ->withParsedBody([
                        '_csrf' => $csrfCookie,
                        'identifier' => 'alice',
                        'password' => 'falsches-passwort-' . $attempt,
                    ]),
            );
            self::assertSame(401, $failRes->getStatusCode());
        }

        // 5. Fehlversuch löst Backoff-Sperre (HTTP 429 + Retry-After: 15) aus!
        $rateLimitedRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login', ['REMOTE_ADDR' => $bruteIp])
                ->withCookieParams(['__Host-hb_csrf' => $csrfCookie])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withParsedBody([
                    '_csrf' => $csrfCookie,
                    'identifier' => 'alice',
                    'password' => 'falsches-passwort-5',
                ]),
        );
        self::assertSame(429, $rateLimitedRes->getStatusCode());
        self::assertSame('15', $rateLimitedRes->getHeaderLine('Retry-After'));
    }

    public function testLoginPlusTotpSucceedsOnceAndRejectsReplayInSameWindow(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var TotpService $totpService */
        $totpService = $container->get(TotpService::class);
        /** @var AuthService $authService */
        $authService = $container->get(AuthService::class);
        /** @var RecoveryCodeService $recoveryCodeService */
        $recoveryCodeService = $container->get(RecoveryCodeService::class);

        $t0 = new DateTimeImmutable('2026-12-07 19:00:00', new DateTimeZone('UTC'));
        $passphrase = 'bergpanorama-sommerwind-2026!';
        $user = new User('bob', 'bob@example.test', $passwordService->hash($passphrase), UserRole::Viewer, $t0);
        $em->persist($user);
        $em->flush();

        $prov = $totpService->generateProvisioningData($user, 'Test', $t0);
        $totp = TOTP::createFromSecret($prov->secret, new FixedOrSystemClock($t0));
        self::assertTrue($totpService->enableForUser($user, $prov->secret, $totp->at(max(0, $t0->getTimestamp())), $t0));
        $recoveryCodeService->generateForUser($user, 2, '198.51.100.5', $t0);

        // Nächstes 30s-Fenster (t1): Login + TOTP erfolgreich
        $t1 = $t0->modify('+30 seconds');
        $step1 = $authService->attemptPasswordLogin('bob', $passphrase, '198.51.100.5', 'UA', $t1);
        self::assertSame(AuthResult::STATUS_MFA_REQUIRED, $step1->status);
        self::assertNotNull($step1->pendingMfaToken);

        $codeT1 = $totp->at(max(0, $t1->getTimestamp()));
        $step2Ok = $authService->verifyMfaLogin($step1->pendingMfaToken, $codeT1, '198.51.100.5', 'UA', $t1);
        self::assertSame(AuthResult::STATUS_AUTHENTICATED, $step2Ok->status);
        self::assertSame('password+totp', $step2Ok->factorUsed);
        self::assertNotNull($step2Ok->createdSession);

        // Identischer TOTP-Code ein 2. Mal im selben Zeitfenster -> abgelehnt (ASVS V6.5.1)!
        $step2Replay = $authService->verifyMfaLogin($step1->pendingMfaToken, $codeT1, '198.51.100.5', 'UA', $t1->modify('+5 seconds'));
        self::assertSame(AuthResult::STATUS_INVALID_MFA, $step2Replay->status);
    }

    /**
     * @param array<string> $setCookieHeaders
     */
    private function extractCookieValue(array $setCookieHeaders, string $cookieName): ?string
    {
        foreach ($setCookieHeaders as $header) {
            if (preg_match('/^' . preg_quote($cookieName, '/') . '=([^;]+)/', $header, $matches) === 1) {
                return rawurldecode($matches[1]);
            }
        }

        return null;
    }

    private function fetchActiveSessionCsrf(EntityManagerInterface $em, string $rawSessionCookie): string
    {
        $hash = hash('sha256', $rawSessionCookie);
        $csrf = $em->getConnection()->fetchOne(
            'SELECT csrf_token FROM user_sessions WHERE id = :id',
            ['id' => $hash],
        );

        return is_string($csrf) ? $csrf : '';
    }
}
