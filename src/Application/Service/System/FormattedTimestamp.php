<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Formatierter Zeitstempel in der gewählten Systemzeitzone inkl. unaufdringlicher UTC-Referenz (E-010).
 */
final readonly class FormattedTimestamp
{
    public function __construct(
        public string $localFormatted,
        public string $timezoneName,
        public string $timezoneAbbr,
        public string $utcFormatted,
        public string $utcShort,
        public bool $isUtc,
    ) {
    }

    /**
     * Klartext-Darstellung für Plaintext-E-Mails und Push-/Chat-Benachrichtigungskanäle.
     *
     * Beispiele:
     * - Europe/Vienna (CET): "13.12.2026 15:42:10 CET (Europe/Vienna · 14:42:10 UTC)"
     * - UTC: "13.12.2026 14:42:10 UTC"
     */
    public function toPlainText(): string
    {
        if ($this->isUtc) {
            return $this->utcFormatted;
        }

        return sprintf(
            '%s (%s · %s)',
            $this->localFormatted,
            $this->timezoneName,
            $this->utcShort,
        );
    }

    /**
     * Kompakte Klartext-Darstellung ohne IANA-Bezeichner (z. B. für Tabellenzeilen im Digest).
     */
    public function toCompactPlainText(): string
    {
        if ($this->isUtc) {
            return $this->utcFormatted;
        }

        return sprintf('%s (%s)', $this->localFormatted, $this->utcShort);
    }
}
