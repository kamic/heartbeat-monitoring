<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

use InvalidArgumentException;

/**
 * Kryptografisch sicherer Token- & Zufallswert-Generator (CSPRNG via random_bytes/random_int).
 *
 * Erfüllt OWASP ASVS 5.0.0 V11.5.1 (>= 128 Bit Entropie für alle unerratbaren Tokens)
 * sowie V6.5.3 / V6.5.4 für Recovery-Codes.
 */
final class TokenGenerator
{
    /**
     * Eindeutiges 32-Zeichen-Alphabet ohne verwechselbare Zeichen (0/O, 1/I/L) → 5 Bit pro Zeichen.
     */
    private const string RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    /**
     * Erzeugt einen Hex-Token mit mindestens 128 Bit (Standard: 256 Bit) Entropie.
     */
    public function generateHexToken(int $byteLength = 32): string
    {
        if ($byteLength < 16) {
            throw new InvalidArgumentException('Token-Entropie muss mindestens 16 Byte (128 Bit) betragen.');
        }

        return bin2hex(random_bytes($byteLength));
    }

    /**
     * Erzeugt einen URL-sicheren Base64Url-Token mit mindestens 128 Bit (Standard: 192 Bit) Entropie.
     */
    public function generateBase64UrlToken(int $byteLength = 24): string
    {
        if ($byteLength < 16) {
            throw new InvalidArgumentException('Token-Entropie muss mindestens 16 Byte (128 Bit) betragen.');
        }

        return rtrim(strtr(base64_encode(random_bytes($byteLength)), '+/', '-_'), '=');
    }

    /**
     * Erzeugt einen 128-Bit-Standort-Ping-Key (22 Zeichen Base64Url) für sichere Slug-URLs.
     */
    public function generatePingKey(): string
    {
        return $this->generateBase64UrlToken(16);
    }

    /**
     * Erzeugt eine RFC-4122-UUIDv4 für healthchecks.io-Kompatibilität.
     *
     * Hinweis: Besitzt 122 Bit Entropie (als begründete Protokoll-Abweichung zu ASVS V11.5.1 dokumentiert).
     */
    public function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        $hex = bin2hex($bytes);

        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12),
        );
    }

    /**
     * Erzeugt Einmal-Recovery-Codes im Format XXXXX-XXXXX (je 50 Bit Entropie, CSPRNG).
     *
     * @return list<string>
     */
    public function generateRecoveryCodes(int $count = 10): array
    {
        if ($count < 1 || $count > 20) {
            throw new InvalidArgumentException('Anzahl der Recovery-Codes muss zwischen 1 und 20 liegen.');
        }

        $alphabetLength = strlen(self::RECOVERY_ALPHABET);
        $codes = [];

        for ($i = 0; $i < $count; $i++) {
            $raw = '';
            for ($j = 0; $j < 10; $j++) {
                $raw .= self::RECOVERY_ALPHABET[random_int(0, $alphabetLength - 1)];
            }
            $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5, 5);
        }

        return $codes;
    }

    /**
     * Erzeugt einen 16-Byte-CSPRNG-Salt für Argon2id-Key-Derivation.
     */
    public function generateKdfSalt(): string
    {
        return random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
    }
}
