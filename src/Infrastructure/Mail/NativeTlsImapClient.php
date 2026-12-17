<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use DateTimeImmutable;
use DateTimeZone;
use Exception;

/**
 * Schlanker, reiner PHP-8.5-IMAP4rev1-Client über TLS-Sockets (ohne `ext-imap`, Shared-Hosting-tauglich, T4.6).
 *
 * Sicherheitsgarantien (OWASP ASVS 5.0.0 V1.3.11, V12.3.1, V12.3.2, V15.2.2):
 * - Erzwingt TLS >= 1.2 (`STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT`)
 * - Strikte Zertifikatsprüfung (`verify_peer=true`, `verify_peer_name=true`, `allow_self_signed=false`)
 * - Kein Fallback auf Klartext: `LOGIN` erfolgt erst nach etablierter TLS-Schicht (IMAPS oder STARTTLS)
 * - Harte Zeitbudget- & Byte-Limits (`BODY.PEEK[TEXT]<0.16384>` verhindert Download riesiger Anhänge)
 * - Vollständiges Sanitizing aller IMAP-Kommandoparameter gegen Command Injection
 */
final class NativeTlsImapClient implements ImapClientInterface
{
    private const int MAX_TEXT_FETCH_BYTES = 16384;
    private const int MAX_RESPONSE_LINES = 500;

    /** @var resource|null */
    private $socket = null;
    private int $tagCounter = 0;
    private float $currentDeadline = 0.0;

    public function connect(ImapConnectionConfig $config): void
    {
        $this->disconnect();
        $this->tagCounter = 0;
        $this->currentDeadline = microtime(true) + (float) $config->timeoutSeconds;

        $cryptoMethod = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
        $context = stream_context_create([
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'allow_self_signed' => false,
                'peer_name' => $config->host,
                'crypto_method' => $cryptoMethod,
                'disable_compression' => true,
            ],
        ]);

        $scheme = $config->encryption === ImapConnectionConfig::ENCRYPTION_SSL ? 'tls' : 'tcp';
        $remote = sprintf('%s://%s:%d', $scheme, $config->host, $config->port);

        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            $remote,
            $errno,
            $errstr,
            (float) $config->timeoutSeconds,
            STREAM_CLIENT_CONNECT,
            $context,
        );

        if (!is_resource($socket)) {
            $isTimeout = $errno === 110 || (is_string($errstr) && stripos($errstr, 'timed out') !== false);

            throw new ImapClientException(
                $isTimeout ? 'IMAP-Verbindungs-Timeout erreicht.' : 'IMAP-TLS-Verbindung fehlgeschlagen.',
                isTimeout: $isTimeout,
            );
        }

        $this->socket = $socket;
        $this->applyRemainingSocketTimeout();

        // Begrüßungszeile lesen (`* OK ...`)
        $greeting = $this->readLine();
        if (!str_starts_with($greeting, '* OK') && !str_starts_with($greeting, '* PREAUTH')) {
            $this->disconnect();

            throw new ImapClientException('Unerwartete IMAP-Server-Begrüßung.');
        }

        // Bei explizitem TLS (`STARTTLS`): Verschlüsselung zwingend vor `LOGIN` aktivieren (ASVS V12.3.1)
        if ($config->encryption === ImapConnectionConfig::ENCRYPTION_TLS) {
            $this->executeCommand('STARTTLS');
            $this->applyRemainingSocketTimeout();
            $upgraded = @stream_socket_enable_crypto($this->socket, true, $cryptoMethod);
            if ($upgraded !== true) {
                $this->disconnect();

                throw new ImapClientException('IMAP-STARTTLS-Upgrade oder Zertifikatsprüfung fehlgeschlagen.');
            }
        }

        // Authentifizierung (erst nach gesicherter TLS-Verbindung, Parameter strikt gequotet nach V1.3.11)
        $loginCommand = sprintf(
            'LOGIN %s %s',
            ImapConnectionConfig::quoteImapString($config->username),
            ImapConnectionConfig::quoteImapString($config->password),
        );
        $this->executeCommand($loginCommand);

        // Ordner auswählen
        $this->executeCommand('SELECT ' . ImapConnectionConfig::quoteImapString($config->folder));
    }

    /**
     * @return list<ImapMessage>
     */
    public function fetchUnseenMessages(int $limit, float $deadlineTimestamp): array
    {
        $this->assertConnected();
        $this->currentDeadline = $deadlineTimestamp;

        $cappedLimit = max(1, min(ImapConnectionConfig::MAX_MESSAGES_LIMIT, $limit));
        $searchLines = $this->executeCommand('UID SEARCH UNSEEN');

        $uids = $this->extractUidsFromSearch($searchLines);
        if ($uids === []) {
            return [];
        }

        // Älteste zuerst bis zum Batch-Limit (max. 20)
        $batchUids = array_slice($uids, 0, $cappedLimit);
        $messages = [];

        foreach ($batchUids as $uid) {
            $this->assertWithinDeadline();
            $fetchCmd = sprintf(
                'UID FETCH %s (BODY.PEEK[HEADER.FIELDS (FROM TO DELIVERED-TO X-ORIGINAL-TO ENVELOPE-TO SUBJECT DATE)] BODY.PEEK[TEXT]<0.%d>)',
                $uid,
                self::MAX_TEXT_FETCH_BYTES,
            );

            $rawBlocks = $this->executeFetchCommand($fetchCmd);
            $messages[] = $this->parseFetchedMessage($uid, $rawBlocks);
        }

        return $messages;
    }

    public function markAsSeen(string $uid): void
    {
        $this->assertConnected();
        if (preg_match('/^[1-9][0-9]*$/', $uid) !== 1) {
            throw new ImapClientException('Ungültige IMAP-UID.');
        }

        $this->executeCommand('UID STORE ' . $uid . ' +FLAGS.SILENT (\Seen)');
    }

    public function disconnect(): void
    {
        if (is_resource($this->socket)) {
            try {
                @fwrite($this->socket, $this->nextTag() . " LOGOUT\r\n");
            } catch (Exception) {
                // Ignorieren beim Schließen
            }
            @fclose($this->socket);
        }

        $this->socket = null;
    }

    /**
     * @return list<string>
     */
    private function executeCommand(string $command): array
    {
        $this->assertConnected();
        $this->assertWithinDeadline();
        $this->applyRemainingSocketTimeout();

        $tag = $this->nextTag();
        $this->writeRaw($tag . ' ' . $command . "\r\n");

        $lines = [];
        for ($i = 0; $i < self::MAX_RESPONSE_LINES; $i++) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $statusPart = substr($line, strlen($tag) + 1);
                if (!str_starts_with(strtoupper($statusPart), 'OK')) {
                    throw new ImapClientException('IMAP-Befehl wurde vom Server abgelehnt.');
                }

                return $lines;
            }
            $lines[] = $line;
        }

        throw new ImapClientException('IMAP-Antwort überschritt das Zeilenlimit.');
    }

    /**
     * Liest eine `UID FETCH`-Antwort inkl. RFC-3501-Literalen (`{<bytes>}\r\n<payload>`).
     *
     * @return array{headers: string, body: string}
     */
    private function executeFetchCommand(string $command): array
    {
        $this->assertConnected();
        $this->assertWithinDeadline();
        $this->applyRemainingSocketTimeout();

        $tag = $this->nextTag();
        $this->writeRaw($tag . ' ' . $command . "\r\n");

        $headers = null;
        $body = null;
        for ($i = 0; $i < self::MAX_RESPONSE_LINES; $i++) {
            $line = $this->readLine();
            if (str_starts_with($line, $tag . ' ')) {
                $statusPart = substr($line, strlen($tag) + 1);
                if (!str_starts_with(strtoupper($statusPart), 'OK')) {
                    throw new ImapClientException('IMAP-FETCH wurde vom Server abgelehnt.');
                }

                return [
                    'headers' => $headers ?? '',
                    'body' => $body ?? '',
                ];
            }

            if (preg_match('/\{(\d+)\}$/', $line, $matches) === 1) {
                $byteLength = (int) $matches[1];
                if ($byteLength > (self::MAX_TEXT_FETCH_BYTES * 2)) {
                    throw new ImapClientException('IMAP-Literal überschreitet das zulässige Größenlimit.');
                }
                $literal = $byteLength > 0 ? $this->readExactBytes($byteLength) : '';
                $upperLine = strtoupper($line);
                if (preg_match('/BODY\[(HEADER|TEXT)[^\]]*\](?:<\d+>)?\s+\{\d+\}$/', $upperLine, $sectionMatch) === 1) {
                    if ($sectionMatch[1] === 'HEADER') {
                        $headers = $literal;
                    } else {
                        $body = $literal;
                    }
                } elseif ($headers === null) {
                    $headers = $literal;
                } elseif ($body === null) {
                    $body = $literal;
                }
            }
        }

        throw new ImapClientException('IMAP-FETCH-Antwort überschritt das Zeilenlimit.');
    }

    /**
     * @param array{headers: string, body: string} $literals
     */
    private function parseFetchedMessage(string $uid, array $literals): ImapMessage
    {
        $rawHeaders = $literals['headers'];
        $rawBody = $literals['body'];

        $headers = $this->parseHeaderBlock($rawHeaders);
        $from = $headers['from'][0] ?? null;

        $recipients = [];
        foreach (['to', 'delivered-to', 'x-original-to', 'envelope-to'] as $rcptKey) {
            foreach ($headers[$rcptKey] ?? [] as $val) {
                $recipients[] = $this->stripControlChars($val);
            }
        }

        $rawSubject = $headers['subject'][0] ?? '';
        $decodedSubject = $this->decodeMimeHeader($rawSubject);

        $receivedAt = null;
        if (isset($headers['date'][0])) {
            try {
                $receivedAt = (new DateTimeImmutable($headers['date'][0]))->setTimezone(new DateTimeZone('UTC'));
            } catch (Exception) {
                $receivedAt = null;
            }
        }

        return new ImapMessage(
            uid: $uid,
            from: $from !== null ? $this->stripControlChars($from) : null,
            recipients: $recipients,
            subject: $this->stripControlChars($decodedSubject),
            body: str_replace("\0", '', $rawBody),
            receivedAt: $receivedAt,
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private function parseHeaderBlock(string $rawHeaders): array
    {
        $unfolded = preg_replace("/\r?\n[ \t]+/", ' ', $rawHeaders);
        $normalized = is_string($unfolded) ? str_replace("\r\n", "\n", $unfolded) : $rawHeaders;
        $lines = explode("\n", $normalized);

        /** @var array<string, list<string>> $headers */
        $headers = [];
        foreach ($lines as $line) {
            $colonPos = strpos($line, ':');
            if ($colonPos === false) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $colonPos)));
            $value = trim(substr($line, $colonPos + 1));
            if ($name !== '' && $value !== '') {
                $headers[$name][] = $value;
            }
        }

        return $headers;
    }

    private function decodeMimeHeader(string $raw): string
    {
        if ($raw === '' || !str_contains($raw, '=?')) {
            return $raw;
        }

        $decoded = @mb_decode_mimeheader($raw);

        return $decoded !== '' ? $decoded : $raw;
    }

    private function stripControlChars(string $value): string
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? trim($cleaned) : '';
    }

    /**
     * @param list<string> $lines
     *
     * @return list<string>
     */
    private function extractUidsFromSearch(array $lines): array
    {
        $uids = [];
        foreach ($lines as $line) {
            if (preg_match('/^\*\s+SEARCH(?:\s+(.*))?$/i', $line, $matches) === 1) {
                $payload = trim($matches[1] ?? '');
                if ($payload === '') {
                    continue;
                }
                $parts = preg_split('/\s+/', $payload);
                if (is_array($parts)) {
                    foreach ($parts as $part) {
                        if (preg_match('/^[1-9][0-9]*$/', $part) === 1) {
                            $uids[] = $part;
                        }
                    }
                }
            }
        }

        return array_values(array_unique($uids));
    }

    private function writeRaw(string $data): void
    {
        $socket = $this->requireSocket();

        $written = @fwrite($socket, $data);
        if ($written === false || $written < strlen($data)) {
            throw new ImapClientException('Fehler beim Schreiben auf den IMAP-Socket.');
        }
    }

    private function readLine(): string
    {
        $socket = $this->requireSocket();
        $this->assertWithinDeadline();
        $this->applyRemainingSocketTimeout();

        $line = @fgets($socket, 8192);
        if ($line === false) {
            $meta = stream_get_meta_data($socket);
            if ($meta['timed_out']) {
                throw new ImapClientException('IMAP-Lese-Timeout erreicht.', isTimeout: true);
            }

            throw new ImapClientException('IMAP-Verbindung unerwartet beendet.');
        }

        return rtrim($line, "\r\n");
    }

    private function readExactBytes(int $length): string
    {
        $socket = $this->requireSocket();

        $buffer = '';
        while (strlen($buffer) < $length) {
            $this->assertWithinDeadline();
            $this->applyRemainingSocketTimeout();
            $remaining = $length - strlen($buffer);
            if ($remaining < 1) {
                break;
            }
            $chunk = @fread($socket, $remaining);
            if ($chunk === false || $chunk === '') {
                $meta = stream_get_meta_data($socket);
                if ($meta['timed_out']) {
                    throw new ImapClientException('IMAP-Lese-Timeout beim Abrufen des Nachrichteninhalts.', isTimeout: true);
                }

                throw new ImapClientException('IMAP-Verbindung während Datenübertragung unterbrochen.');
            }
            $buffer .= $chunk;
        }

        return $buffer;
    }

    /**
     * @return resource
     */
    private function requireSocket()
    {
        if (!is_resource($this->socket)) {
            throw new ImapClientException('Keine aktive IMAP-Verbindung.');
        }

        return $this->socket;
    }

    private function assertConnected(): void
    {
        if (!is_resource($this->socket)) {
            throw new ImapClientException('Keine aktive IMAP-Verbindung.');
        }
    }

    private function assertWithinDeadline(): void
    {
        if ($this->currentDeadline > 0.0 && microtime(true) >= $this->currentDeadline) {
            throw new ImapClientException('IMAP-Zeitbudget überschritten.', isTimeout: true);
        }
    }

    private function applyRemainingSocketTimeout(): void
    {
        if (!is_resource($this->socket) || $this->currentDeadline <= 0.0) {
            return;
        }

        $remaining = $this->currentDeadline - microtime(true);
        if ($remaining <= 0.0) {
            throw new ImapClientException('IMAP-Zeitbudget überschritten.', isTimeout: true);
        }

        $sec = (int) floor($remaining);
        $usec = (int) round(($remaining - $sec) * 1_000_000);
        if ($sec === 0 && $usec < 50_000) {
            $usec = 50_000;
        }

        stream_set_timeout($this->socket, $sec, $usec);
    }

    private function nextTag(): string
    {
        $this->tagCounter++;

        return 'A' . str_pad((string) $this->tagCounter, 4, '0', STR_PAD_LEFT);
    }
}
