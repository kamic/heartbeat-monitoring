<?php

declare(strict_types=1);

namespace App\Adapter\Heartbeat;

use App\Application\Service\SettingsService;
use App\Domain\Enum\HeartbeatAdapterType;

/**
 * Adapter 5 – E-Mail-Heartbeat via TLS-gesicherten IMAP-Abruf (ADR-07, T4.6).
 *
 * Im Gegensatz zu den 4 HTTP-Adaptern arbeitet dieser Adapter als Pull-Adapter
 * im Cron-Durchlauf über `ImapPollingService`.
 */
final readonly class EmailHeartbeatAdapter implements HeartbeatAdapterInterface
{
    public function getType(): HeartbeatAdapterType
    {
        return HeartbeatAdapterType::Email;
    }

    public function getSettingKey(): string
    {
        return SettingsService::KEY_ENDPOINT_EMAIL_IMAP;
    }

    public function getLabel(): string
    {
        return 'E-Mail via IMAP';
    }

    public function getDescription(): string
    {
        return 'TLS-gesicherter IMAP-Abruf für Geräte, die nur Status-E-Mails senden können (Plus-Adressierung hb+<token>@... oder Betreff-Token, Absender-Whitelist & Filter-Regeln).';
    }

    public function isHttpEndpoint(): bool
    {
        return false;
    }
}
