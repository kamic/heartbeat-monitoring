<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

/**
 * Unveränderliche Anzeige-Konfiguration für Vorschau- und Übersichts-Metriken eines Geräts (E-013).
 *
 * Leere Listen bedeuten jeweils „automatischer Smart-Default“.
 */
final readonly class MetricDisplayConfig
{
    /**
     * @param list<string> $previewKeys Bis zu 4 Metrik-Schlüssel für die Geräte-Vorschau in der Standort-Liste
     * @param list<string> $chartKeys Bis zu 8 Metrik-Schlüssel für die Verlaufsgrafiken auf `/devices/{id}`
     */
    public function __construct(
        public array $previewKeys = [],
        public array $chartKeys = [],
    ) {
    }

    public function hasCustomPreview(): bool
    {
        return $this->previewKeys !== [];
    }

    public function hasCustomCharts(): bool
    {
        return $this->chartKeys !== [];
    }

    public function isDefault(): bool
    {
        return $this->previewKeys === [] && $this->chartKeys === [];
    }
}
