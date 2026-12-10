<?php

declare(strict_types=1);

namespace App\Tests\Integration\Service;

use App\Application\Service\Auth\FixedOrSystemClock;
use App\Application\Service\Auth\RecoveryCodeService;
use App\Application\Service\Auth\TotpService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserRecoveryCode;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use DOMDocument;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Tests für `TotpService` (SVG-QR-Code & Replay-Schutz) und `RecoveryCodeService` (T2.4).
 *
 * Verifiziert OWASP ASVS 5.0.0 V6.5.1–V6.5.5.
 */
final class TotpAndRecoveryCodeServiceTest extends TestCase
{
    public function testTotpLocalSvgQrGenerationEncryptionAndStrictReplayProtection(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x11", 32));
        $totpService = new TotpService($em, $crypto);

        $user = new User('admin', 'admin@example.test', '$argon2id$hash', UserRole::Admin);
        $em->persist($user);
        $em->flush();

        $t0 = new DateTimeImmutable('2026-12-07 15:00:00', new DateTimeZone('UTC'));
        $provisioning = $totpService->generateProvisioningData($user, 'Heimnetz Status', $t0);

        // 160-Bit Base32-Secret (32 Base32-Zeichen) + lokaler SVG-Data-URI ohne externen Dienst
        self::assertGreaterThanOrEqual(32, strlen($provisioning->secret));
        self::assertStringStartsWith('otpauth://totp/', $provisioning->provisioningUri);
        self::assertStringStartsWith('data:image/svg+xml;base64,', $provisioning->qrCodeDataUri);

        $decodedSvg = base64_decode(substr($provisioning->qrCodeDataUri, strlen('data:image/svg+xml;base64,')), true);
        self::assertIsString($decodedSvg);
        self::assertStringContainsString('<svg', $decodedSvg);
        self::assertStringNotContainsString('<script', strtolower($decodedSvg));

        // Gültiges, parsebares SVG mit viewBox und tatsächlich gezeichneten QR-Modulen (Regressionsschutz)
        $dom = new DOMDocument();
        self::assertTrue($dom->loadXML($decodedSvg, LIBXML_NONET));
        $root = $dom->documentElement;
        self::assertNotNull($root);
        self::assertSame('svg', $root->localName);
        self::assertNotSame('', $root->getAttribute('viewBox'));
        self::assertGreaterThan(0, $dom->getElementsByTagName('path')->length);

        // Keine externen Referenzen außer dem W3C-SVG-Namespace (CSP img-src 'self' data:)
        $svgWithoutW3cNs = str_replace('http://www.w3.org/', '', $decodedSvg);
        self::assertStringNotContainsString('http://', $svgWithoutW3cNs);
        self::assertStringNotContainsString('https://', $svgWithoutW3cNs);

        // Falschen Setup-Code ablehnen
        self::assertFalse($totpService->enableForUser($user, $provisioning->secret, '000000', $t0));
        self::assertFalse($user->isTotpEnabled());

        // Korrekten Setup-Code für Slice t0 akzeptieren -> Secret verschlüsselt gespeichert, mustSetupMfa = false
        $helperTotp = TOTP::createFromSecret($provisioning->secret, new FixedOrSystemClock($t0));
        $setupCode = $helperTotp->at(max(0, $t0->getTimestamp()));

        self::assertTrue($totpService->enableForUser($user, $provisioning->secret, $setupCode, $t0));
        self::assertTrue($user->isTotpEnabled());
        self::assertFalse($user->mustSetupMfa());
        self::assertIsString($user->getTotpSecretEnc());
        self::assertStringStartsWith(CryptoService::VERSION_PREFIX, $user->getTotpSecretEnc());
        self::assertStringNotContainsString($provisioning->secret, $user->getTotpSecretEnc());

        // Replay-Schutz (ASVS V6.5.1): Setup-Code darf im selben 30s-Fenster NICHT erneut akzeptiert werden!
        self::assertFalse($totpService->verifyAndConsumeForUser($user, $setupCode, $t0->modify('+5 seconds')));

        // Nächstes 30s-Fenster (t0 + 30s) -> neuer Code wird 1x akzeptiert
        $t1 = $t0->modify('+30 seconds');
        $codeSlice1 = $helperTotp->at(max(0, $t1->getTimestamp()));
        self::assertTrue($totpService->verifyAndConsumeForUser($user, $codeSlice1, $t1));

        // Identischer Code im selben 30s-Fenster 2. Mal abgelehnt (Replay)!
        self::assertFalse($totpService->verifyAndConsumeForUser($user, $codeSlice1, $t1->modify('+10 seconds')));

        // Älterer Code aus t0 trotz Leeway abgelehnt!
        self::assertFalse($totpService->verifyAndConsumeForUser($user, $setupCode, $t1->modify('+10 seconds')));

        // Übernächstes 30s-Fenster (t0 + 60s) -> frischer Code wieder akzeptiert
        $t2 = $t0->modify('+60 seconds');
        $codeSlice2 = $helperTotp->at(max(0, $t2->getTimestamp()));
        self::assertTrue($totpService->verifyAndConsumeForUser($user, $codeSlice2, $t2));
    }

    public function testRecoveryCodesAreArgon2idHashedAndStrictlySingleUse(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $passwordService = new PasswordService(
            commonPasswordsFile: dirname(__DIR__, 3) . '/resources/data/common-passwords.txt',
            argonOptions: ['memory_cost' => 8192, 'time_cost' => 1, 'threads' => 1],
        );
        $auditLogger = new AuditLogger($em->getConnection(), new Logger('recovery-test', [new TestHandler()]));
        $recoveryService = new RecoveryCodeService($em, new TokenGenerator(), $passwordService, $auditLogger);

        $user = new User('viewer', 'viewer@example.test', '$argon2id$hash', UserRole::Viewer);
        $em->persist($user);
        $em->flush();

        $codes = $recoveryService->generateForUser($user, 10, '198.51.100.1');
        self::assertCount(10, $codes);
        self::assertCount(10, array_unique($codes));
        self::assertSame(10, $recoveryService->countRemaining($user));

        // Alle 10 Codes liegen ausschließlich als Argon2id-Hashes in der DB (ASVS V6.5.2)
        /** @var list<UserRecoveryCode> $stored */
        $stored = $em->getRepository(UserRecoveryCode::class)->findBy(['user' => $user]);
        self::assertCount(10, $stored);
        foreach ($stored as $row) {
            self::assertStringStartsWith('$argon2id$', $row->getCodeHash());
        }

        // 1. Verwendung (auch klein und ohne Bindestrich) erfolgreich
        $firstCode = $codes[0];
        $normalizedInput = strtolower(str_replace('-', '', $firstCode));
        self::assertTrue($recoveryService->verifyAndConsume($user, $normalizedInput, '198.51.100.1'));
        self::assertSame(9, $recoveryService->countRemaining($user));

        // 2. Verwendung desselben Codes strikt abgelehnt (ASVS V6.5.1)
        self::assertFalse($recoveryService->verifyAndConsume($user, $firstCode, '198.51.100.1'));
        self::assertSame(9, $recoveryService->countRemaining($user));

        // Ungültiger Code abgelehnt
        self::assertFalse($recoveryService->verifyAndConsume($user, 'AAAAA-BBBBB', '198.51.100.1'));

        // Neugenerierung ersetzt alle alten Codes vollständig
        $newCodes = $recoveryService->generateForUser($user, 10, '198.51.100.1');
        self::assertSame(10, $recoveryService->countRemaining($user));
        self::assertFalse($recoveryService->verifyAndConsume($user, $codes[1], '198.51.100.1'));
        self::assertTrue($recoveryService->verifyAndConsume($user, $newCodes[0], '198.51.100.1'));
    }
}
