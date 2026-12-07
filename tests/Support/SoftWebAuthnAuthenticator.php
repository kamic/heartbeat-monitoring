<?php

declare(strict_types=1);

namespace App\Tests\Support;

use CBOR\ByteStringObject;
use CBOR\MapItem;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use OpenSSLAsymmetricKey;
use RuntimeException;

/**
 * Kryptografisch echter WebAuthn-ES256-Software-Authenticator (ECDSA P-256) für deterministische Tests.
 *
 * Erzeugt echte `attestationObject`-CBOR-Strukturen (`fmt: none`), echte `authenticatorData`
 * (UP/UV/AT-Flags + Sign-Count) sowie echte ECDSA-SHA256-Assertion-Signaturen gegen `web-auth/webauthn-lib`.
 */
final class SoftWebAuthnAuthenticator
{
    private OpenSSLAsymmetricKey $privateKey;
    private string $xCoord;
    private string $yCoord;
    private string $credentialId;

    public function __construct(?string $credentialId = null)
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new RuntimeException('ECDSA-P256-Schlüsselerzeugung fehlgeschlagen.');
        }

        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !is_array($details['ec'] ?? null)) {
            throw new RuntimeException('EC-Schlüsseldetails konnten nicht gelesen werden.');
        }

        $x = is_string($details['ec']['x'] ?? null) ? $details['ec']['x'] : '';
        $y = is_string($details['ec']['y'] ?? null) ? $details['ec']['y'] : '';

        $this->privateKey = $key;
        $this->xCoord = str_pad($x, 32, "\x00", STR_PAD_LEFT);
        $this->yCoord = str_pad($y, 32, "\x00", STR_PAD_LEFT);
        $this->credentialId = $credentialId ?? random_bytes(32);
    }

    /**
     * Erzeugt eine echte WebAuthn-Attestation-Antwort (JSON) für `navigator.credentials.create()`.
     */
    public function createAttestationJson(
        string $rpId,
        string $origin,
        string $challengeBase64Url,
        int $signCount = 0,
        bool $userVerified = true,
    ): string {
        $clientDataJson = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challengeBase64Url,
            'origin' => $origin,
            'crossOrigin' => false,
        ], JSON_UNESCAPED_SLASHES);

        // COSE EC2 Public Key (kty=2, alg=-7 ES256, crv=1 P-256, x=-2, y=-3)
        $cosePublicKey = (string) MapObject::create([
            MapItem::create(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2)),
            MapItem::create(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-7)),
            MapItem::create(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1)),
            MapItem::create(NegativeIntegerObject::create(-2), ByteStringObject::create($this->xCoord)),
            MapItem::create(NegativeIntegerObject::create(-3), ByteStringObject::create($this->yCoord)),
        ]);

        $rpIdHash = hash('sha256', $rpId, true);
        // Flags: UP (0x01) | UV (0x04) | AT (0x40)
        $flags = 0x01 | ($userVerified ? 0x04 : 0x00) | 0x40;
        $aaguid = str_repeat("\x00", 16);
        $credIdLen = pack('n', strlen($this->credentialId));
        $authData = $rpIdHash . chr($flags) . pack('N', $signCount) . $aaguid . $credIdLen . $this->credentialId . $cosePublicKey;

        $attestationObject = (string) MapObject::create([
            MapItem::create(TextStringObject::create('fmt'), TextStringObject::create('none')),
            MapItem::create(TextStringObject::create('attStmt'), MapObject::create([])),
            MapItem::create(TextStringObject::create('authData'), ByteStringObject::create($authData)),
        ]);

        $encodedId = self::base64UrlEncode($this->credentialId);

        return (string) json_encode([
            'id' => $encodedId,
            'rawId' => $encodedId,
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => self::base64UrlEncode($clientDataJson),
                'attestationObject' => self::base64UrlEncode($attestationObject),
                'transports' => ['internal'],
            ],
        ], JSON_UNESCAPED_SLASHES);
    }

    /**
     * Erzeugt eine echte signierte WebAuthn-Assertion-Antwort (JSON) für `navigator.credentials.get()`.
     */
    public function createAssertionJson(
        string $rpId,
        string $origin,
        string $challengeBase64Url,
        string $userHandle,
        int $signCount,
        bool $userVerified = true,
    ): string {
        $clientDataJson = (string) json_encode([
            'type' => 'webauthn.get',
            'challenge' => $challengeBase64Url,
            'origin' => $origin,
            'crossOrigin' => false,
        ], JSON_UNESCAPED_SLASHES);

        $rpIdHash = hash('sha256', $rpId, true);
        // Flags: UP (0x01) | UV (0x04)
        $flags = 0x01 | ($userVerified ? 0x04 : 0x00);
        $authData = $rpIdHash . chr($flags) . pack('N', $signCount);

        $clientDataHash = hash('sha256', $clientDataJson, true);
        $signedPayload = $authData . $clientDataHash;

        $signature = '';
        if (!openssl_sign($signedPayload, $signature, $this->privateKey, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('ECDSA-Signatur fehlgeschlagen.');
        }

        $encodedId = self::base64UrlEncode($this->credentialId);

        return (string) json_encode([
            'id' => $encodedId,
            'rawId' => $encodedId,
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => self::base64UrlEncode($clientDataJson),
                'authenticatorData' => self::base64UrlEncode($authData),
                'signature' => self::base64UrlEncode($signature),
                'userHandle' => self::base64UrlEncode($userHandle),
            ],
        ], JSON_UNESCAPED_SLASHES);
    }

    public static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $encoded): string
    {
        $remainder = strlen($encoded) % 4;
        $padded = $remainder === 0 ? $encoded : $encoded . str_repeat('=', 4 - $remainder);
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);

        return $decoded !== false ? $decoded : '';
    }
}
