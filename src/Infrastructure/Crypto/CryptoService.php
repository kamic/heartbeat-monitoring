<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

use App\Config\BootstrapConfig;
use SodiumException;
use Throwable;

/**
 * Zentraler Kryptografie-Dienst auf Basis von libsodium.
 *
 * - Authentifizierte Verschlüsselung (AEAD): XChaCha20-Poly1305 (256-Bit-Schlüssel, 192-Bit-Nonce)
 * - Krypto-Agilität via Versions-Präfix (`v1:`) und expliziter Re-Encryption-Methode (ASVS V11.2.2)
 * - Argon2id-Key-Derivation für passwortgeschützte portable Backups (ASVS V11.4.4)
 * - SHA-256-Lookup-Hashes und Vergleiche in konstanter Zeit (ASVS V11.2.4 / V11.4.1)
 */
final class CryptoService
{
    public const string VERSION_PREFIX = 'v1:';

    private string $masterKeyBytes;

    public function __construct(#[\SensitiveParameter] string $masterKeyBytes)
    {
        if (strlen($masterKeyBytes) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new CryptoException('Master-Key muss exakt 32 Byte lang sein.');
        }

        $this->masterKeyBytes = $masterKeyBytes;
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['masterKeyBytes' => '[REDACTED]'];
    }

    public function __destruct()
    {
        $key = $this->masterKeyBytes;
        $this->masterKeyBytes = '';
        if ($key !== '') {
            sodium_memzero($key);
        }
    }

    public static function fromBootstrapConfig(BootstrapConfig $config): self
    {
        return new self($config->getMasterKeyBytes());
    }

    /**
     * Verschlüsselt einen Klartext mit dem konfigurierten App-Master-Key.
     *
     * @param string $associatedData Optionaler Kontext (z. B. "app_settings:smtp_password") als AAD
     */
    public function encrypt(#[\SensitiveParameter] string $plaintext, string $associatedData = ''): string
    {
        return $this->encryptWithKey($plaintext, $this->masterKeyBytes, $associatedData);
    }

    /**
     * Entschlüsselt einen mit `encrypt()` erzeugten Chiffretext.
     */
    public function decrypt(string $payload, string $associatedData = ''): string
    {
        return $this->decryptWithKey($payload, $this->masterKeyBytes, $associatedData);
    }

    /**
     * Verschlüsselt einen Klartext mit einem explizit übergebenen 32-Byte-Schlüssel (z. B. Backup-Key).
     */
    public function encryptWithKey(#[\SensitiveParameter] string $plaintext, #[\SensitiveParameter] string $keyBytes, string $associatedData = ''): string
    {
        if (strlen($keyBytes) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new CryptoException('Ungültige Schlüssellänge für AEAD-Verschlüsselung.');
        }

        try {
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $plaintext,
                $associatedData,
                $nonce,
                $keyBytes,
            );
        } catch (Throwable) {
            throw new CryptoException('Verschlüsselung fehlgeschlagen.');
        }

        return self::VERSION_PREFIX . $this->base64UrlEncode($nonce . $ciphertext);
    }

    /**
     * Entschlüsselt einen Chiffretext mit einem explizit übergebenen 32-Byte-Schlüssel.
     */
    public function decryptWithKey(string $payload, #[\SensitiveParameter] string $keyBytes, string $associatedData = ''): string
    {
        if (strlen($keyBytes) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new CryptoException('Ungültige Schlüssellänge für AEAD-Entschlüsselung.');
        }

        if (!str_starts_with($payload, self::VERSION_PREFIX)) {
            throw new CryptoException('Unbekanntes oder nicht unterstütztes Chiffretext-Format.');
        }

        $encoded = substr($payload, strlen(self::VERSION_PREFIX));
        $binary = $this->base64UrlDecode($encoded);

        $nonceLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $minLength = $nonceLength + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
        if (strlen($binary) < $minLength) {
            throw new CryptoException('Chiffretext ist unvollständig oder beschädigt.');
        }

        $nonce = substr($binary, 0, $nonceLength);
        $ciphertext = substr($binary, $nonceLength);

        try {
            $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                $ciphertext,
                $associatedData,
                $nonce,
                $keyBytes,
            );
        } catch (SodiumException) {
            throw new CryptoException('Entschlüsselung fehlgeschlagen.');
        }

        if ($plaintext === false) {
            throw new CryptoException('Authentifizierung oder Entschlüsselung fehlgeschlagen.');
        }

        return $plaintext;
    }

    /**
     * Schlüsselt einen bestehenden Chiffretext auf einen neuen 32-Byte-Master-Key um (Key-Rotation, ASVS V11.2.2).
     */
    public function reEncrypt(string $payload, #[\SensitiveParameter] string $newKeyBytes, string $associatedData = ''): string
    {
        $plaintext = $this->decrypt($payload, $associatedData);
        try {
            return $this->encryptWithKey($plaintext, $newKeyBytes, $associatedData);
        } finally {
            sodium_memzero($plaintext);
        }
    }

    /**
     * Leitet per Argon2id einen 32-Byte-Schlüssel aus einem Passwort und einem 16-Byte-Salt ab (ASVS V11.4.4).
     *
     * @param int<1, max> $opsLimit
     * @param int<8192, max> $memLimit
     */
    public function deriveKeyFromPassword(
        #[\SensitiveParameter] string $password,
        string $salt,
        int $opsLimit = SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE,
        int $memLimit = SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE,
    ): string {
        if ($password === '') {
            throw new CryptoException('Passwort für Schlüsselableitung darf nicht leer sein.');
        }

        if (strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            throw new CryptoException('Salt muss exakt 16 Byte lang sein.');
        }

        try {
            return sodium_crypto_pwhash(
                SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES,
                $password,
                $salt,
                $opsLimit,
                $memLimit,
                SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
            );
        } catch (SodiumException) {
            throw new CryptoException('Schlüsselableitung fehlgeschlagen.');
        }
    }

    /**
     * Erzeugt einen kollisionsresistenten SHA-256-Hash (64 Hex-Zeichen) für Token-Lookups (ASVS V11.4.1 / V11.4.3).
     */
    public function hashLookupToken(#[\SensitiveParameter] string $rawToken): string
    {
        return hash('sha256', $rawToken);
    }

    /**
     * Vergleicht zwei Strings in konstanter Zeit gegen Timing-Angriffe (ASVS V11.2.4).
     */
    public function constantTimeEquals(string $knownString, string $userString): bool
    {
        return hash_equals($knownString, $userString);
    }

    private function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    private function base64UrlDecode(string $encoded): string
    {
        if ($encoded === '' || preg_match('/^[A-Za-z0-9\-_]+$/', $encoded) !== 1) {
            throw new CryptoException('Ungültige Base64Url-Kodierung.');
        }

        $remainder = strlen($encoded) % 4;
        if ($remainder === 1) {
            throw new CryptoException('Ungültige Base64Url-Länge.');
        }

        $padded = $remainder === 0 ? $encoded : $encoded . str_repeat('=', 4 - $remainder);
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);
        if ($decoded === false) {
            throw new CryptoException('Base64Url-Dekodierung fehlgeschlagen.');
        }

        return $decoded;
    }
}
