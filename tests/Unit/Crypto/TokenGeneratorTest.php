<?php

declare(strict_types=1);

namespace App\Tests\Unit\Crypto;

use App\Infrastructure\Crypto\TokenGenerator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class TokenGeneratorTest extends TestCase
{
    private TokenGenerator $generator;

    protected function setUp(): void
    {
        $this->generator = new TokenGenerator();
    }

    public function testGenerateHexTokenProvidesAtLeast128BitEntropy(): void
    {
        $token256 = $this->generator->generateHexToken();
        $token128 = $this->generator->generateHexToken(16);

        self::assertSame(64, strlen($token256));
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $token256);
        self::assertSame(32, strlen($token128));
        self::assertNotSame($token256, $this->generator->generateHexToken());
    }

    public function testGeneratePingKeyAndBase64UrlTokenAreUrlSafe(): void
    {
        $pingKey = $this->generator->generatePingKey();
        $token192 = $this->generator->generateBase64UrlToken(24);

        // 16 Byte Base64Url ohne Padding = exakt 22 Zeichen (128 Bit Entropie).
        self::assertSame(22, strlen($pingKey));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9\-_]{22}$/', $pingKey);

        // 24 Byte Base64Url ohne Padding = exakt 32 Zeichen (192 Bit Entropie).
        self::assertSame(32, strlen($token192));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9\-_]{32}$/', $token192);
        self::assertNotSame($pingKey, $this->generator->generatePingKey());
    }

    public function testGenerateUuidV4ConformsToRfc4122(): void
    {
        $uuid1 = $this->generator->generateUuidV4();
        $uuid2 = $this->generator->generateUuidV4();

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $uuid1,
        );
        self::assertNotSame($uuid1, $uuid2);
    }

    public function testGenerateRecoveryCodesHaveValidFormatAndAlphabet(): void
    {
        $codes = $this->generator->generateRecoveryCodes(10);

        self::assertCount(10, $codes);
        self::assertCount(10, array_unique($codes));

        foreach ($codes as $code) {
            self::assertMatchesRegularExpression('/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{5}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{5}$/', $code);
        }
    }

    public function testGenerateKdfSaltLength(): void
    {
        $salt = $this->generator->generateKdfSalt();
        self::assertSame(SODIUM_CRYPTO_PWHASH_SALTBYTES, strlen($salt));
    }

    public function testRejectsLowEntropyTokensAndInvalidRecoveryCounts(): void
    {
        try {
            $this->generator->generateHexToken(15);
            self::fail('Token < 16 Byte muss abgelehnt werden.');
        } catch (InvalidArgumentException) {
            // Erwartet (ASVS V11.5.1)
        }

        try {
            $this->generator->generateBase64UrlToken(8);
            self::fail('Base64Url-Token < 16 Byte muss abgelehnt werden.');
        } catch (InvalidArgumentException) {
            // Erwartet (ASVS V11.5.1)
        }

        $this->expectException(InvalidArgumentException::class);
        $this->generator->generateRecoveryCodes(0);
    }
}
