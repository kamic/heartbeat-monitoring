<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Modulare Benachrichtigungskanäle je Benutzer (ADR-10).
 */
enum NotificationChannelType: string
{
    case Email = 'email';
    case Pushover = 'pushover';
    case Ntfy = 'ntfy';
    case Telegram = 'telegram';
    case Gotify = 'gotify';
    case Discord = 'discord';
    case Slack = 'slack';
    case Webhook = 'webhook';
}
