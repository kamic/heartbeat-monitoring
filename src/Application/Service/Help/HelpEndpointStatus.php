<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

/**
 * Aktivierungsstatus eines Heartbeat-Endpunkts für die Admin-Hilfeansicht (T6.6).
 */
final readonly class HelpEndpointStatus
{
    public function __construct(
        public string $key,
        public string $label,
        public bool $enabled,
    ) {
    }
}
