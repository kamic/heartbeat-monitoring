<?php

declare(strict_types=1);

namespace App\Infrastructure\Logging;

/**
 * Zentrale Bereinigung & Maskierung für alle Audit- und Anwendungslogs.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V16.2.5: Kein Klartext-Logging von Passwörtern, Tokens, Secrets, Cookies oder Hashes
 * - V16.4.1: Schutz vor Log-Injection (Entfernung von CR/LF, NUL und Steuerzeichen)
 */
final class LogSanitizer
{
    public const string REDACTED = '[REDACTED]';

    private const int MAX_DEPTH = 6;
    private const int MAX_VALUE_LENGTH = 1000;

    /**
     * Schlüsselnamen-Teilstrings, deren Werte stets vollständig maskiert werden.
     *
     * @var list<string>
     */
    private const array SENSITIVE_KEY_FRAGMENTS = [
        'password',
        'passwd',
        'secret',
        'token',
        'authorization',
        'cookie',
        'api_key',
        'apikey',
        'private_key',
        'master_key',
        'totp',
        'recovery_code',
        'passphrase',
        'credential',
        'config_enc',
        'bearer',
        'ping_key',
        'ping_uuid',
        'ping_token',
        'session_id',
    ];

    /**
     * Bereinigt einen einzelnen String gegen Log-Injection (CRLF/Steuerzeichen)
     * und maskiert eingebettete Secrets.
     */
    public static function sanitizeString(string $value, int $maxLength = self::MAX_VALUE_LENGTH): string
    {
        // ASVS V16.4.1: CR, LF, Tab, NUL und sonstige ASCII-Steuerzeichen neutralisieren.
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);
        $clean = is_string($clean) ? trim($clean) : '';

        if ($clean === '') {
            return '';
        }

        $clean = self::redactInlineSecrets($clean);

        if (mb_strlen($clean, 'UTF-8') > $maxLength) {
            return mb_substr($clean, 0, $maxLength, 'UTF-8');
        }

        return $clean;
    }

    /**
     * Bereinigt und maskiert ein strukturiertes Detail-Array rekursiv.
     *
     * @param array<string, mixed> $context
     *
     * @return array<string, mixed>
     */
    public static function sanitizeContext(array $context, int $depth = 0): array
    {
        if ($depth >= self::MAX_DEPTH) {
            return ['_truncated' => true];
        }

        $sanitized = [];
        foreach ($context as $key => $value) {
            $cleanKey = self::sanitizeString($key, 100);
            if ($cleanKey === '') {
                continue;
            }

            if (self::isSensitiveKey($cleanKey)) {
                $sanitized[$cleanKey] = self::REDACTED;
                continue;
            }

            $sanitized[$cleanKey] = self::sanitizeValue($value, $depth + 1);
        }

        return $sanitized;
    }

    public static function isSensitiveKey(string $key): bool
    {
        $lower = strtolower($key);
        foreach (self::SENSITIVE_KEY_FRAGMENTS as $fragment) {
            if (str_contains($lower, $fragment)) {
                return true;
            }
        }

        return false;
    }

    private static function sanitizeValue(mixed $value, int $depth): mixed
    {
        if ($value === null || is_bool($value) || is_int($value) || is_float($value)) {
            return $value;
        }

        if (is_string($value)) {
            return self::sanitizeString($value);
        }

        if (is_array($value)) {
            if ($depth >= self::MAX_DEPTH) {
                return '[TRUNCATED]';
            }

            $result = [];
            foreach ($value as $k => $v) {
                if (is_string($k)) {
                    $cleanK = self::sanitizeString($k, 100);
                    $result[$cleanK] = self::isSensitiveKey($cleanK)
                        ? self::REDACTED
                        : self::sanitizeValue($v, $depth + 1);
                } else {
                    $result[$k] = self::sanitizeValue($v, $depth + 1);
                }
            }

            return $result;
        }

        if ($value instanceof \DateTimeInterface) {
            return \DateTimeImmutable::createFromInterface($value)
                ->setTimezone(new \DateTimeZone('UTC'))
                ->format('Y-m-d\TH:i:s\Z');
        }

        if ($value instanceof \BackedEnum) {
            return self::sanitizeString((string) $value->value);
        }

        return '[OBJECT:' . get_debug_type($value) . ']';
    }

    private static function redactInlineSecrets(string $text): string
    {
        $patterns = [
            // Authorization: Bearer / Basic Tokens
            '/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+\/]+=*/i' => '$1 ' . self::REDACTED,
            // Argon2-Passworthashes
            '/\$argon2(?:id|i|d)\$[^\s"\',;]+/i' => self::REDACTED,
            // libsodium-Chiffretexte mit v1:-Präfix
            '/\bv1:[A-Za-z0-9\-_]{32,}\b/' => self::REDACTED,
            // Inline-Schlüssel-Wert-Paare wie password=geheim oder token:abc
            '/\b(password|passwd|secret|token|api_key|apikey)\s*([=:])\s*[^\s"\',;]+/i' => '$1$2' . self::REDACTED,
        ];

        $result = $text;
        foreach ($patterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $result);
            if (is_string($replaced)) {
                $result = $replaced;
            }
        }

        return $result;
    }
}
