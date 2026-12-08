<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

/**
 * Abstraktion für den TLS-gesicherten IMAP-Abruf (erlaubt deterministische Mock-Tests in PHPUnit).
 */
interface ImapClientInterface
{
    /**
     * Stellt eine TLS-gesicherte IMAP-Verbindung her, authentifiziert sich und wählt den konfigurierten Ordner.
     *
     * @throws ImapClientException bei Verbindungs-, TLS-, Authentifizierungs- oder Timeout-Fehlern
     */
    public function connect(ImapConnectionConfig $config): void;

    /**
     * Ruft bis zu `$limit` ungelesene Nachrichten (`UNSEEN`) unter strikter Beachtung der Wall-Clock-Deadline ab.
     *
     * @return list<ImapMessage>
     *
     * @throws ImapClientException bei Timeout oder Protokollfehler
     */
    public function fetchUnseenMessages(int $limit, float $deadlineTimestamp): array;

    /**
     * Markiert eine Nachricht im gewählten Ordner als gelesen (`\Seen`).
     *
     * @throws ImapClientException
     */
    public function markAsSeen(string $uid): void;

    /**
     * Beendet die IMAP-Sitzung sauber (`LOGOUT`) und schließt den Socket.
     */
    public function disconnect(): void;
}
