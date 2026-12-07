<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

/**
 * Einrichtungsdaten für einen neuen TOTP-Faktor inkl. lokal generiertem SVG-QR-Code (ohne externen Dienst).
 */
final readonly class TotpProvisioningData
{
    /**
     * @param non-empty-string $secret
     */
    public function __construct(
        public string $secret,
        public string $provisioningUri,
        public string $qrCodeDataUri,
    ) {
    }
}
