<?php

declare(strict_types=1);

namespace App\Http;

/**
 * Klassifiziert die Host-Zone einer eingehenden HTTP-Anfrage (ADR-03 / ASVS V3.5.4).
 */
enum HostZone: string
{
    case Ui = 'ui';
    case Ping = 'ping';
    case Unknown = 'unknown';
}
