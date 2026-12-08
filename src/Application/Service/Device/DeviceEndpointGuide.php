<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

/**
 * Admin-exklusive kopierbare Endpunkt-Anleitung je aktiviertem Heartbeat-Adapter (T6.3, ASVS V8.2.3).
 */
final readonly class DeviceEndpointGuide
{
    public function __construct(
        public string $adapterKey,
        public string $label,
        public string $primaryLabel,
        public string $primaryValue,
        public ?string $secondaryLabel,
        public ?string $secondaryValue,
        public string $exampleLabel,
        public string $exampleCommand,
        public string $hint,
    ) {
    }
}
