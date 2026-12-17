<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use InvalidArgumentException;

/**
 * Validierte Verbindungs-Konfiguration für den TLS-gesicherten IMAP-Abruf (T4.6).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.11: Strikte Ablehnung von CRLF/NUL/Steuerzeichen zum Schutz vor IMAP-Command-Injection
 * - V12.3.1: Ausschließlich verschlüsselte Verbindungen (`ssl` = IMAPS oder `tls` = STARTTLS); kein Klartext-Fallback
 * - V15.2.2: Harte Grenzen für Timeout (max. 5 s) und Batch-Größe (max. 20 Mails)
 */
final readonly class ImapConnectionConfig
{
    public const int DEFAULT_PORT = 993;
    public const int DEFAULT_TIMEOUT_SECONDS = 5;
    public const int MAX_TIMEOUT_SECONDS = 5;
    public const int DEFAULT_MAX_MESSAGES = 20;
    public const int MAX_MESSAGES_LIMIT = 20;

    public const string ENCRYPTION_SSL = 'ssl';
    public const string ENCRYPTION_TLS = 'tls';

    public string $host;
    public int $port;
    public string $encryption;
    public string $username;
    public string $password;
    public string $folder;
    public int $timeoutSeconds;
    public int $maxMessages;

    public function __construct(
        string $host,
        int $port,
        string $encryption,
        string $username,
        #[\SensitiveParameter] string $password,
        string $folder = 'INBOX',
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        int $maxMessages = self::DEFAULT_MAX_MESSAGES,
    ) {
        if (preg_match('/[\r\n\x00]/', $host) === 1) {
            throw new InvalidArgumentException('Ungültiger IMAP-Host.');
        }

        $cleanHost = strtolower(trim($host));
        if (
            $cleanHost === ''
            || strlen($cleanHost) > 253
            || preg_match('/[\x00-\x20\x7F"\'\\\\]/', $cleanHost) === 1
            || preg_match('/^[a-z0-9._:-]+$/', $cleanHost) !== 1
        ) {
            throw new InvalidArgumentException('Ungültiger IMAP-Host.');
        }

        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Ungültiger IMAP-Port (erlaubt: 1–65535).');
        }

        $cleanEncryption = strtolower(trim($encryption));
        if ($cleanEncryption !== self::ENCRYPTION_SSL && $cleanEncryption !== self::ENCRYPTION_TLS) {
            throw new InvalidArgumentException('IMAP erfordert eine verschlüsselte Verbindung (ssl oder tls; Klartext ist unzulässig).');
        }

        if (preg_match('/[\r\n\x00]/', $username) === 1) {
            throw new InvalidArgumentException('Ungültiger IMAP-Benutzername.');
        }

        $cleanUser = trim($username);
        if ($cleanUser === '') {
            throw new InvalidArgumentException('Ungültiger IMAP-Benutzername.');
        }

        if ($password === '' || preg_match('/[\r\n\x00]/', $password) === 1) {
            throw new InvalidArgumentException('Ungültiges IMAP-Passwort.');
        }

        if (preg_match('/[\r\n\x00]/', $folder) === 1) {
            throw new InvalidArgumentException('Ungültiger IMAP-Ordnername.');
        }

        $cleanFolder = trim($folder);
        if (
            $cleanFolder === ''
            || strlen($cleanFolder) > 128
            || preg_match('/["\'\\\\]/', $cleanFolder) === 1
            || preg_match('/^[A-Za-z0-9._\/ -]+$/', $cleanFolder) !== 1
        ) {
            throw new InvalidArgumentException('Ungültiger IMAP-Ordnername.');
        }

        $this->host = $cleanHost;
        $this->port = $port;
        $this->encryption = $cleanEncryption;
        $this->username = $cleanUser;
        $this->password = $password;
        $this->folder = $cleanFolder;
        $this->timeoutSeconds = max(1, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
        $this->maxMessages = max(1, min(self::MAX_MESSAGES_LIMIT, $maxMessages));
    }

    /**
     * Maskiert Zeichenketten sicher als RFC-3501-Quoted-String (ASVS V1.3.11).
     */
    public static function quoteImapString(string $value): string
    {
        if (preg_match('/[\r\n\x00]/', $value) === 1) {
            throw new InvalidArgumentException('IMAP-Parameter darf keine Steuerzeichen (CR/LF/NUL) enthalten.');
        }

        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $value) . '"';
    }
}
