<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use InvalidArgumentException;

/**
 * Validierte SMTP-Verbindungskonfiguration für ausgehende E-Mails (T5.2).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.11: Strikte Ablehnung von CRLF/NUL in Host, Zugangsdaten & Absender-Feldern gegen SMTP-Header-Injection
 * - V12.3.1: Ausschließlich verschlüsselte Verbindungen (`tls` = STARTTLS oder `ssl` = SMTPS); kein Klartext-Fallback
 * - V15.2.2: Kurzes Verbindungs-Timeout (Standard 5 s) für Shared-Hosting-/Cron-Zeitbudget
 */
final readonly class SmtpConfig
{
    public const int DEFAULT_PORT = 587;
    public const int DEFAULT_TIMEOUT_SECONDS = 5;
    public const int MAX_TIMEOUT_SECONDS = 10;

    public const string ENCRYPTION_TLS = 'tls';
    public const string ENCRYPTION_SSL = 'ssl';

    public string $host;
    public int $port;
    public string $encryption;
    public ?string $username;
    public ?string $password;
    public string $fromEmail;
    public string $fromName;
    public int $timeoutSeconds;

    public function __construct(
        string $host,
        int $port,
        string $encryption,
        ?string $username,
        #[\SensitiveParameter] ?string $password,
        string $fromEmail,
        string $fromName = 'Heartbeat Monitoring',
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
    ) {
        if (preg_match('/[\r\n\x00]/', $host) === 1) {
            throw new InvalidArgumentException('Ungültiger SMTP-Host.');
        }

        $cleanHost = strtolower(trim($host));
        if (
            $cleanHost === ''
            || strlen($cleanHost) > 253
            || preg_match('/[\x00-\x20\x7F"\'\\\\]/', $cleanHost) === 1
            || preg_match('/^[a-z0-9._:-]+$/', $cleanHost) !== 1
        ) {
            throw new InvalidArgumentException('Ungültiger SMTP-Host.');
        }

        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Ungültiger SMTP-Port (erlaubt: 1–65535).');
        }

        $cleanEncryption = strtolower(trim($encryption));
        if ($cleanEncryption !== self::ENCRYPTION_TLS && $cleanEncryption !== self::ENCRYPTION_SSL) {
            throw new InvalidArgumentException('SMTP erfordert eine verschlüsselte Verbindung (tls oder ssl; Klartext ist unzulässig).');
        }

        $cleanUser = null;
        if ($username !== null) {
            if (preg_match('/[\r\n\x00]/', $username) === 1) {
                throw new InvalidArgumentException('Ungültiger SMTP-Benutzername.');
            }
            $trimmedUser = trim($username);
            $cleanUser = $trimmedUser !== '' ? $trimmedUser : null;
        }

        $cleanPass = null;
        if ($password !== null && $password !== '') {
            if (preg_match('/[\r\n\x00]/', $password) === 1) {
                throw new InvalidArgumentException('Ungültiges SMTP-Passwort.');
            }
            $cleanPass = $password;
        }

        if (preg_match('/[\r\n\x00]/', $fromEmail) === 1) {
            throw new InvalidArgumentException('Ungültige SMTP-Absenderadresse.');
        }

        $cleanFromEmail = strtolower(trim($fromEmail));
        if (
            $cleanFromEmail === ''
            || strlen($cleanFromEmail) > 254
            || filter_var($cleanFromEmail, FILTER_VALIDATE_EMAIL) === false
        ) {
            throw new InvalidArgumentException('Ungültige SMTP-Absenderadresse.');
        }

        if (preg_match('/[\r\n\x00]/', $fromName) === 1) {
            throw new InvalidArgumentException('Ungültiger SMTP-Absendername.');
        }

        $cleanFromName = trim($fromName);
        if (mb_strlen($cleanFromName, 'UTF-8') > 120) {
            throw new InvalidArgumentException('Der SMTP-Absendername darf maximal 120 Zeichen lang sein.');
        }

        $this->host = $cleanHost;
        $this->port = $port;
        $this->encryption = $cleanEncryption;
        $this->username = $cleanUser;
        $this->password = $cleanPass;
        $this->fromEmail = $cleanFromEmail;
        $this->fromName = $cleanFromName !== '' ? $cleanFromName : 'Heartbeat Monitoring';
        $this->timeoutSeconds = max(1, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
    }
}
