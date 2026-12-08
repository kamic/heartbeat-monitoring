<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use DateTimeImmutable;

/**
 * Einzelne abgerufene E-Mail-Nachricht aus dem IMAP-Postfach (T4.6).
 */
final readonly class ImapMessage
{
    /**
     * @param list<string> $recipients Alle Empfängeradressen aus To, Delivered-To, X-Original-To & Envelope-To
     */
    public function __construct(
        public string $uid,
        public ?string $from,
        public array $recipients,
        public string $subject,
        public string $body,
        public ?DateTimeImmutable $receivedAt = null,
    ) {
    }
}
