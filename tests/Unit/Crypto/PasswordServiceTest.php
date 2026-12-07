<?php

declare(strict_types=1);

namespace App\Tests\Unit\Crypto;

use App\Infrastructure\Crypto\BreachedPasswordCheckerInterface;
use App\Infrastructure\Crypto\PasswordService;
use PHPUnit\Framework\TestCase;

final class PasswordServiceTest extends TestCase
{
    private string $commonPasswordsFile;

    protected function setUp(): void
    {
        $this->commonPasswordsFile = dirname(__DIR__, 3) . '/resources/data/common-passwords.txt';
    }

    private function createService(?BreachedPasswordCheckerInterface $checker = null): PasswordService
    {
        // Geringere Argon2-Kosten nur im Unit-Test für schnelle deterministische Ausführung.
        return new PasswordService(
            commonPasswordsFile: $this->commonPasswordsFile,
            breachedChecker: $checker,
            argonOptions: [
                'memory_cost' => 16384,
                'time_cost' => 2,
                'threads' => 1,
            ],
        );
    }

    public function testBundledBlocklistMeetsAsvsMinimumOf3000Passwords(): void
    {
        $service = $this->createService();
        self::assertGreaterThanOrEqual(3000, $service->getCommonPasswordCount());
    }

    public function testAcceptsLongPassphraseWithoutForcedCharacterClasses(): void
    {
        $service = $this->createService();

        // ASVS V6.2.5: Reine Kleinbuchstaben-Passphrase ohne Ziffern/Sonderzeichen muss erlaubt sein.
        $result = $service->validatePolicy('kaffee sonne wolken waldweg');
        self::assertTrue($result->valid);
        self::assertSame([], $result->errors);

        // ASVS V6.2.9: Passwörter mit >= 64 Zeichen müssen erlaubt sein.
        $longPassword = str_repeat('a9x!', 20); // 80 Zeichen
        self::assertTrue($service->validatePolicy($longPassword)->valid);
    }

    public function testRejectsTooShortAndTooLongPasswords(): void
    {
        $service = $this->createService();

        self::assertFalse($service->validatePolicy('kurz1234567')->valid); // 11 Zeichen
        self::assertFalse($service->validatePolicy(str_repeat('x', 129))->valid); // 129 Bytes
    }

    public function testRejectsCommonBreachedPasswordsFromBundledList(): void
    {
        $service = $this->createService();

        // Bekannte Einträge aus resources/data/common-passwords.txt (auch mit Großbuchstaben)
        $result1 = $service->validatePolicy('1qaz2wsx3edc');
        $result2 = $service->validatePolicy('Q1W2E3R4T5Y6');

        self::assertFalse($result1->valid);
        self::assertFalse($result2->valid);
    }

    public function testRejectsStaticAndDynamicContextWords(): void
    {
        $service = $this->createService();

        // ASVS V6.1.2 / V6.2.11: Statische & dynamische Kontextbegriffe ablehnen
        self::assertFalse($service->validatePolicy('Heartbeat2026!')->valid);
        self::assertFalse($service->validatePolicy('home-assistant_123')->valid);
        self::assertFalse($service->validatePolicy('world4you2026')->valid);
        self::assertFalse($service->validatePolicy('mkaindleinsberger2026', ['mkaindleinsberger'])->valid);
    }

    public function testUsesOptionalBreachedPasswordChecker(): void
    {
        $checker = new class implements BreachedPasswordCheckerInterface {
            public function isBreached(string $password): bool
            {
                return $password === 'geleakte-passphrase-beispiel';
            }
        };

        $service = $this->createService($checker);

        self::assertFalse($service->validatePolicy('geleakte-passphrase-beispiel')->valid);
        self::assertTrue($service->validatePolicy('sichere-einzigartige-passphrase-ok')->valid);
    }

    public function testArgon2idHashingPreservesExactPasswordWithoutTruncation(): void
    {
        $service = $this->createService();

        // ASVS V6.2.8: Keine Kürzung bei 72 Zeichen (im Gegensatz zu bcrypt) und keine Groß/Kleinschreibungs-Änderung.
        $pwA = str_repeat('Ab3$', 22) . 'X'; // 89 Zeichen
        $pwB = str_repeat('Ab3$', 22) . 'Y'; // 89 Zeichen, nur letztes Zeichen anders

        $hash = $service->hash($pwA);

        self::assertStringStartsWith('$argon2id$', $hash);
        self::assertTrue($service->verify($pwA, $hash));
        self::assertFalse($service->verify($pwB, $hash));
        self::assertFalse($service->verify(strtolower($pwA), $hash));
        self::assertFalse($service->needsRehash($hash));
    }

    public function testRecoveryCodeHashingAndVerification(): void
    {
        $service = $this->createService();
        $hash = $service->hashRecoveryCode('AB34C-DEF56');

        self::assertStringStartsWith('$argon2id$', $hash);
        self::assertTrue($service->verifyRecoveryCode('AB34C-DEF56', $hash));
        self::assertTrue($service->verifyRecoveryCode('ab34cdef56', $hash));
        self::assertFalse($service->verifyRecoveryCode('AB34C-DEF57', $hash));
    }
}
