<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Unterstützte modulare Heartbeat-Eingangsadapter (ADR-07).
 */
enum HeartbeatAdapterType: string
{
    case Healthchecks = 'healthchecks';
    case UptimeKuma = 'uptime_kuma';
    case CustomApi = 'custom_api';
    case Webhook = 'webhook';
    case Email = 'email';
}
