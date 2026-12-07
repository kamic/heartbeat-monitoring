<?php

declare(strict_types=1);

namespace App\Tests\Integration\Auth;

use App\Application\Security\AuthorizationException;
use App\Application\Service\Auth\AuthResult;
use App\Application\Service\Auth\PasskeyException;
use App\Application\Service\Auth\PasskeyService;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\SoftWebAuthnAuthenticator;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Kryptografische WebAuthn-/Passkey-Integrationstests (T2.5).
 *
 * Verifiziert OWASP ASVS 5.0.0 V6.3.3, V6.3.4, V6.5.6, V6.7.2 und V11.6.1:
 * - >= 256-Bit Challenge, Einmalverwendung & TTL 5 Min
 * - Registrierung mit Label + Abschluss MFA-Onboarding
 * - Passwortloser Discoverable-Login mit `userVerification=required`
 * - Passkey als 2. Faktor
 * - Sign-Count-Prüfung (Klon-Erkennung bei stagnierendem/sinkendem Counter)
 * - Schutz vor Löschen des letzten verbleibenden MFA-Faktors
 */
final class PasskeyServiceTest extends TestCase
{
    public function testChallengeEntropyRegistrationDiscoverableLoginSignCountAndSecondFactor(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasskeyService $passkeyService */
        $passkeyService = $container->get(PasskeyService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $t0 = new DateTimeImmutable('2026-12-07 20:00:00', new DateTimeZone('UTC'));
        $user = new User('admin', 'admin@example.test', '$argon2id$hash', UserRole::Admin, $t0);
        $user->setMustSetupMfa(true, $t0);
        $em->persist($user);
        $em->flush();

        $session = $sessionService->createSession($user, '198.51.100.10', 'Browser', true, $t0)->session;
        $authenticator = new SoftWebAuthnAuthenticator();

        // 1. Challenge-Erzeugung prüfen (>= 256 Bit = 32 Byte, userVerification=required, ASVS V6.7.2)
        $regChallenge = $passkeyService->beginRegistration($user, $t0);
        /** @var mixed $regOptions */
        $regOptions = json_decode($regChallenge->optionsJson, true);
        self::assertIsArray($regOptions);
        self::assertIsString($regOptions['challenge']);
        $rawChallengeBytes = SoftWebAuthnAuthenticator::base64UrlDecode($regOptions['challenge']);
        self::assertSame(32, strlen($rawChallengeBytes));
        self::assertIsArray($regOptions['authenticatorSelection']);
        self::assertSame('required', $regOptions['authenticatorSelection']['userVerification']);
        self::assertSame('required', $regOptions['authenticatorSelection']['residentKey']);

        // 2. Abgelaufene Challenge (> 5 Min) wird abgelehnt
        $attestationJson = $authenticator->createAttestationJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $regOptions['challenge'],
            signCount: 0,
            userVerified: true,
        );

        try {
            $passkeyService->completeRegistration(
                $user,
                $session,
                $regChallenge->encryptedChallengeCookie,
                $attestationJson,
                'YubiKey 5C',
                '198.51.100.10',
                'Browser',
                $t0->modify('+301 seconds'),
            );
            self::fail('Abgelaufene Challenge hätte abgelehnt werden müssen.');
        } catch (PasskeyException) {
            // Erwartet
        }

        // 3. Gültige Passkey-Registrierung schließt Onboarding ab, erzeugt 10 Recovery-Codes & regeneriert Session
        $regResult = $passkeyService->completeRegistration(
            $user,
            $session,
            $regChallenge->encryptedChallengeCookie,
            $attestationJson,
            'YubiKey 5C',
            '198.51.100.10',
            'Browser',
            $t0->modify('+30 seconds'),
        );

        self::assertSame('YubiKey 5C', $regResult['passkey']->getLabel());
        self::assertFalse($user->mustSetupMfa());
        self::assertCount(10, $regResult['recoveryCodes']);
        self::assertNotNull($regResult['session']);

        // 4. Einmalverwendung der Challenge: Replay desselben Challenge-Cookies abgelehnt!
        try {
            $passkeyService->completeRegistration(
                $user,
                $regResult['session']->session,
                $regChallenge->encryptedChallengeCookie,
                $attestationJson,
                'Replay Key',
                '198.51.100.10',
                'Browser',
                $t0->modify('+35 seconds'),
            );
            self::fail('Challenge-Replay hätte abgelehnt werden müssen.');
        } catch (PasskeyException) {
            // Erwartet
        }

        // 5. Passwortloser Discoverable-Login mit UV=required & Sign-Count 1 -> erfolgreich!
        $loginChallenge = $passkeyService->beginDiscoverableLogin($t0->modify('+1 minute'));
        /** @var mixed $loginOptions */
        $loginOptions = json_decode($loginChallenge->optionsJson, true);
        self::assertIsArray($loginOptions);
        self::assertIsString($loginOptions['challenge']);
        self::assertSame('required', $loginOptions['userVerification']);
        self::assertSame(32, strlen(SoftWebAuthnAuthenticator::base64UrlDecode($loginOptions['challenge'])));

        $assertionSign1 = $authenticator->createAssertionJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $loginOptions['challenge'],
            userHandle: (string) $user->getId(),
            signCount: 1,
            userVerified: true,
        );

        $loginOk = $passkeyService->completeDiscoverableLogin(
            $loginChallenge->encryptedChallengeCookie,
            $assertionSign1,
            '198.51.100.10',
            'Browser',
            $t0->modify('+70 seconds'),
        );
        self::assertSame(AuthResult::STATUS_AUTHENTICATED, $loginOk->status);
        self::assertSame('passkey_discoverable_uv', $loginOk->factorUsed);
        self::assertNotNull($loginOk->createdSession);

        $reloadedPasskey = $em->find(UserPasskey::class, $regResult['passkey']->getId());
        self::assertInstanceOf(UserPasskey::class, $reloadedPasskey);
        self::assertSame(1, $reloadedPasskey->getSignCount());

        // 6. Assertion ohne User-Verification (UV=false) wird strikt abgelehnt (ASVS V6.3.3)!
        $noUvChallenge = $passkeyService->beginDiscoverableLogin($t0->modify('+2 minutes'));
        /** @var mixed $noUvOptions */
        $noUvOptions = json_decode($noUvChallenge->optionsJson, true);
        self::assertIsArray($noUvOptions);
        self::assertIsString($noUvOptions['challenge']);

        $assertionNoUv = $authenticator->createAssertionJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $noUvOptions['challenge'],
            userHandle: (string) $user->getId(),
            signCount: 2,
            userVerified: false,
        );
        $noUvResult = $passkeyService->completeDiscoverableLogin(
            $noUvChallenge->encryptedChallengeCookie,
            $assertionNoUv,
            '198.51.100.10',
            'Browser',
            $t0->modify('+125 seconds'),
        );
        self::assertSame(AuthResult::STATUS_INVALID_MFA, $noUvResult->status);

        // 7. Sign-Count-Prüfung: Höherer Counter (5) OK, gleicher/niedrigerer Counter (5 bzw. 3) abgelehnt!
        $sc5Challenge = $passkeyService->beginDiscoverableLogin($t0->modify('+3 minutes'));
        /** @var mixed $sc5Options */
        $sc5Options = json_decode($sc5Challenge->optionsJson, true);
        self::assertIsArray($sc5Options);
        self::assertIsString($sc5Options['challenge']);

        $assertionSign5 = $authenticator->createAssertionJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $sc5Options['challenge'],
            userHandle: (string) $user->getId(),
            signCount: 5,
            userVerified: true,
        );
        $sc5Result = $passkeyService->completeDiscoverableLogin(
            $sc5Challenge->encryptedChallengeCookie,
            $assertionSign5,
            '198.51.100.10',
            'Browser',
            $t0->modify('+185 seconds'),
        );
        self::assertSame(AuthResult::STATUS_AUTHENTICATED, $sc5Result->status);
        self::assertSame(5, $reloadedPasskey->getSignCount());

        // Klon-Erkennung: Sign-Count 3 (<= 5) muss fehlschlagen!
        $cloneChallenge = $passkeyService->beginDiscoverableLogin($t0->modify('+4 minutes'));
        /** @var mixed $cloneOptions */
        $cloneOptions = json_decode($cloneChallenge->optionsJson, true);
        self::assertIsArray($cloneOptions);
        self::assertIsString($cloneOptions['challenge']);

        $assertionClone = $authenticator->createAssertionJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $cloneOptions['challenge'],
            userHandle: (string) $user->getId(),
            signCount: 3,
            userVerified: true,
        );
        $cloneResult = $passkeyService->completeDiscoverableLogin(
            $cloneChallenge->encryptedChallengeCookie,
            $assertionClone,
            '198.51.100.10',
            'Browser',
            $t0->modify('+245 seconds'),
        );
        self::assertSame(AuthResult::STATUS_INVALID_MFA, $cloneResult->status);

        // 8. Passkey als 2. Faktor (mit signCount = 6) -> erfolgreich (`password+passkey`)
        $mfa2Challenge = $passkeyService->beginSecondFactorAuth($user, $t0->modify('+5 minutes'));
        /** @var mixed $mfa2Options */
        $mfa2Options = json_decode($mfa2Challenge->optionsJson, true);
        self::assertIsArray($mfa2Options);
        self::assertIsString($mfa2Options['challenge']);
        self::assertNotEmpty($mfa2Options['allowCredentials']);

        $assertionSign6 = $authenticator->createAssertionJson(
            rpId: 'ops.example.test',
            origin: 'https://ops.example.test',
            challengeBase64Url: $mfa2Options['challenge'],
            userHandle: (string) $user->getId(),
            signCount: 6,
            userVerified: true,
        );
        $mfa2Result = $passkeyService->completeSecondFactorAuth(
            $user,
            $mfa2Challenge->encryptedChallengeCookie,
            $assertionSign6,
            '198.51.100.10',
            'Browser',
            $t0->modify('+305 seconds'),
        );
        self::assertSame(AuthResult::STATUS_AUTHENTICATED, $mfa2Result->status);
        self::assertSame('password+passkey', $mfa2Result->factorUsed);
        self::assertSame(6, $reloadedPasskey->getSignCount());
    }

    public function testDeletePasskeyProtectsLastRemainingMfaFactorAndEnforcesOwnership(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasskeyService $passkeyService */
        $passkeyService = $container->get(PasskeyService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $t0 = new DateTimeImmutable('2026-12-07 21:00:00', new DateTimeZone('UTC'));
        $owner = new User('owner', 'owner@example.test', '$argon2id$hash', UserRole::Admin, $t0);
        $other = new User('other', 'other@example.test', '$argon2id$hash', UserRole::Viewer, $t0);
        $em->persist($owner);
        $em->persist($other);
        $em->flush();

        $session = $sessionService->createSession($owner, '198.51.100.1', 'UA', true, $t0)->session;

        // 1. Ersten Passkey registrieren (kein TOTP aktiv!)
        $auth1 = new SoftWebAuthnAuthenticator();
        $c1 = $passkeyService->beginRegistration($owner, $t0);
        /** @var mixed $opt1 */
        $opt1 = json_decode($c1->optionsJson, true);
        self::assertIsArray($opt1);
        self::assertIsString($opt1['challenge']);
        $r1 = $passkeyService->completeRegistration(
            $owner,
            $session,
            $c1->encryptedChallengeCookie,
            $auth1->createAttestationJson('ops.example.test', 'https://ops.example.test', $opt1['challenge']),
            'Passkey 1',
            '198.51.100.1',
            'UA',
            $t0->modify('+5 seconds'),
        );
        $pk1Id = (int) $r1['passkey']->getId();
        self::assertNotNull($r1['session']);

        // Fremder Benutzer darf Passkey nicht löschen (AuthorizationException)
        try {
            $passkeyService->deletePasskey($other, $pk1Id, '198.51.100.2', $t0->modify('+10 seconds'));
            self::fail('Fremder Benutzer hätte Passkey nicht löschen dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // Eigentümer darf den LETZTEN MFA-Faktor nicht löschen (ASVS V6.3.3)!
        try {
            $passkeyService->deletePasskey($owner, $pk1Id, '198.51.100.1', $t0->modify('+15 seconds'));
            self::fail('Löschen des letzten MFA-Faktors hätte blockiert werden müssen.');
        } catch (PasskeyException) {
            // Erwartet
        }

        // 2. Zweiten Passkey registrieren -> danach darf Passkey 1 gelöscht werden!
        $auth2 = new SoftWebAuthnAuthenticator();
        $c2 = $passkeyService->beginRegistration($owner, $t0->modify('+20 seconds'));
        /** @var mixed $opt2 */
        $opt2 = json_decode($c2->optionsJson, true);
        self::assertIsArray($opt2);
        self::assertIsString($opt2['challenge']);
        $r2 = $passkeyService->completeRegistration(
            $owner,
            $r1['session']->session,
            $c2->encryptedChallengeCookie,
            $auth2->createAttestationJson('ops.example.test', 'https://ops.example.test', $opt2['challenge']),
            'Passkey 2',
            '198.51.100.1',
            'UA',
            $t0->modify('+25 seconds'),
        );
        $pk2Id = (int) $r2['passkey']->getId();

        $passkeyService->deletePasskey($owner, $pk1Id, '198.51.100.1', $t0->modify('+30 seconds'));
        self::assertCount(1, $passkeyService->listPasskeysForUser($owner));

        // Nun ist Passkey 2 der letzte verbleibende Faktor -> Löschen erneut blockiert!
        $this->expectException(PasskeyException::class);
        $passkeyService->deletePasskey($owner, $pk2Id, '198.51.100.1', $t0->modify('+35 seconds'));
    }

    public function testHttpEndpointsForDiscoverableLoginOptionsAndVerification(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        $user = new User('webuser', 'webuser@example.test', '$argon2id$hash', UserRole::Admin);
        $user->setMustSetupMfa(true);
        $em->persist($user);
        $em->flush();

        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        $createdSession = $sessionService->createSession($user, '198.51.100.20', 'Browser');

        $factory = new ServerRequestFactory();
        $authenticator = new SoftWebAuthnAuthenticator();

        // 1. POST /passkeys/register/options
        $optRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/passkeys/register/options')
                ->withCookieParams(['__Host-hb_session' => $createdSession->rawSessionToken])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('X-CSRF-Token', $createdSession->session->getCsrfToken()),
        );
        self::assertSame(200, $optRes->getStatusCode());
        /** @var mixed $optData */
        $optData = json_decode((string) $optRes->getBody(), true);
        self::assertIsArray($optData);
        self::assertIsString($optData['challenge']);

        $challengeCookie = $this->extractCookieValue($optRes->getHeader('Set-Cookie'), '__Host-hb_webauthn_challenge');
        self::assertNotNull($challengeCookie);

        // 2. POST /passkeys/register/verify
        $verifyRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/passkeys/register/verify')
                ->withCookieParams([
                    '__Host-hb_session' => $createdSession->rawSessionToken,
                    '__Host-hb_webauthn_challenge' => $challengeCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('X-CSRF-Token', $createdSession->session->getCsrfToken())
                ->withParsedBody([
                    'label' => 'MacBook TouchID',
                    'credential' => $authenticator->createAttestationJson('ops.example.test', 'https://ops.example.test', $optData['challenge']),
                ]),
        );
        self::assertSame(201, $verifyRes->getStatusCode());
        /** @var mixed $verifyData */
        $verifyData = json_decode((string) $verifyRes->getBody(), true);
        self::assertIsArray($verifyData);
        self::assertSame('registered', $verifyData['status']);
        self::assertSame('MacBook TouchID', $verifyData['label']);

        // 3. Passwortloser HTTP-Login via /login/passkey/options & /login/passkey/verify
        $loginPage = $app->handle($factory->createServerRequest('GET', 'https://ops.example.test/login'));
        $preCsrf = $this->extractCookieValue($loginPage->getHeader('Set-Cookie'), '__Host-hb_csrf');
        self::assertNotNull($preCsrf);

        $loginOptRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login/passkey/options')
                ->withCookieParams(['__Host-hb_csrf' => $preCsrf])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('X-CSRF-Token', $preCsrf),
        );
        self::assertSame(200, $loginOptRes->getStatusCode());
        /** @var mixed $loginOptData */
        $loginOptData = json_decode((string) $loginOptRes->getBody(), true);
        self::assertIsArray($loginOptData);
        self::assertIsString($loginOptData['challenge']);
        $loginChallengeCookie = $this->extractCookieValue($loginOptRes->getHeader('Set-Cookie'), '__Host-hb_webauthn_challenge');
        self::assertNotNull($loginChallengeCookie);

        $loginVerifyRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/login/passkey/verify')
                ->withCookieParams([
                    '__Host-hb_csrf' => $preCsrf,
                    '__Host-hb_webauthn_challenge' => $loginChallengeCookie,
                ])
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('X-CSRF-Token', $preCsrf)
                ->withParsedBody([
                    'credential' => $authenticator->createAssertionJson(
                        'ops.example.test',
                        'https://ops.example.test',
                        $loginOptData['challenge'],
                        (string) $user->getId(),
                        1,
                        true,
                    ),
                ]),
        );
        self::assertSame(200, $loginVerifyRes->getStatusCode());
        self::assertNotNull($this->extractCookieValue($loginVerifyRes->getHeader('Set-Cookie'), '__Host-hb_session'));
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
}
