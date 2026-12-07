<?php

declare(strict_types=1);

namespace App\Tests\Unit\Crypto;

use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use PHPUnit\Framework\TestCase;

final class CryptoServiceTest extends TestCase
{
    private CryptoService $crypto;

    protected function setUp(): void
    {
        $this->crypto = new CryptoService(str_repeat("\x11", 32));
    }

    public function testEncryptDecryptRoundtripWithAndWithoutAssociatedData(): void
    {
        $plaintext = 'geheimes-smtp-passwort-mit-ümlauten-🔐';

        $cipher1 = $this->crypto->encrypt($plaintext, 'app_settings:smtp_password');
        $cipher2 = $this->crypto->encrypt($plaintext, 'app_settings:smtp_password');

        self::assertStringStartsWith(CryptoService::VERSION_PREFIX, $cipher1);
        // Jeder Aufruf muss eine eigene CSPRNG-Nonce erzeugen (ASVS V11.3.4).
        self::assertNotSame($cipher1, $cipher2);
        self::assertSame($plaintext, $this->crypto->decrypt($cipher1, 'app_settings:smtp_password'));
        self::assertSame($plaintext, $this->crypto->decrypt($cipher2, 'app_settings:smtp_password'));

        $noAad = $this->crypto->encrypt('plain-value');
        self::assertSame('plain-value', $this->crypto->decrypt($noAad));
    }

    public function testDecryptFailsOnWrongAssociatedData(): void
    {
        $cipher = $this->crypto->encrypt('secret', 'context:a');

        $this->expectException(CryptoException::class);
        $this->crypto->decrypt($cipher, 'context:b');
    }

    public function testDecryptFailsOnTamperedCiphertext(): void
    {
        $cipher = $this->crypto->encrypt('integrity-protected-payload', 'aad');
        // Zeichen innerhalb des Poly1305-Tags manipulieren (nicht das letzte Base64Url-Padding-Zeichen).
        $pos = strlen($cipher) - 4;
        $char = $cipher[$pos];
        $tampered = substr($cipher, 0, $pos) . ($char === 'A' ? 'B' : 'A') . substr($cipher, $pos + 1);

        $this->expectException(CryptoException::class);
        $this->crypto->decrypt($tampered, 'aad');
    }

    public function testDecryptFailsOnWrongKeyAndUnknownVersion(): void
    {
        $cipher = $this->crypto->encrypt('secret');
        $otherCrypto = new CryptoService(str_repeat("\x22", 32));

        try {
            $otherCrypto->decrypt($cipher);
            self::fail('Entschlüsselung mit falschem Schlüssel hätte fehlschlagen müssen.');
        } catch (CryptoException) {
            // Erwartet
        }

        $this->expectException(CryptoException::class);
        $this->crypto->decrypt('v99:invalid');
    }

    public function testReEncryptRotatesToNewMasterKey(): void
    {
        $newKey = str_repeat("\x33", 32);
        $oldCipher = $this->crypto->encrypt('totp-secret-base32', 'users:totp');

        $rotatedCipher = $this->crypto->reEncrypt($oldCipher, $newKey, 'users:totp');
        $newCrypto = new CryptoService($newKey);

        self::assertNotSame($oldCipher, $rotatedCipher);
        self::assertSame('totp-secret-base32', $newCrypto->decrypt($rotatedCipher, 'users:totp'));
    }

    public function testPasswordKeyDerivationAndEncryptWithDerivedKey(): void
    {
        $tokens = new TokenGenerator();
        $salt1 = $tokens->generateKdfSalt();
        $salt2 = $tokens->generateKdfSalt();

        // Im Test bewusst INTERACTIVE-Limits für schnelle deterministische Ausführung.
        $key1a = $this->crypto->deriveKeyFromPassword(
            'backup-passphrase-example',
            $salt1,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
        );
        $key1b = $this->crypto->deriveKeyFromPassword(
            'backup-passphrase-example',
            $salt1,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
        );
        $key2 = $this->crypto->deriveKeyFromPassword(
            'backup-passphrase-example',
            $salt2,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
        );

        self::assertSame(32, strlen($key1a));
        self::assertSame($key1a, $key1b);
        self::assertNotSame($key1a, $key2);

        $encrypted = $this->crypto->encryptWithKey('{"backup":true}', $key1a, 'backup:v1');
        self::assertSame('{"backup":true}', $this->crypto->decryptWithKey($encrypted, $key1b, 'backup:v1'));
    }

    public function testHashLookupTokenAndConstantTimeEquals(): void
    {
        $hash = $this->crypto->hashLookupToken('sample-token-value');

        self::assertSame(64, strlen($hash));
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $hash);
        self::assertTrue($this->crypto->constantTimeEquals($hash, hash('sha256', 'sample-token-value')));
        self::assertFalse($this->crypto->constantTimeEquals($hash, hash('sha256', 'other-token-value')));
    }
}
