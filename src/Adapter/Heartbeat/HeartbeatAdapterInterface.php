<?php

declare(strict_types=1);

namespace App\Adapter\Heartbeat;

use App\Domain\Enum\HeartbeatAdapterType;

/**
 * Gemeinsamer Vertrag für alle modularen Heartbeat-Eingangsadapter (ADR-07, T4.1).
 *
 * Jeder Adapter deklariert seinen eindeutigen Typ, seinen Einstellungs-Toggle-Schlüssel
 * in `app_settings` sowie Metadaten für Einstellungen und Hilfeseiten.
 */
interface HeartbeatAdapterInterface
{
    public function getType(): HeartbeatAdapterType;

    /**
     * Schlüssel in `app_settings`, über den dieser Endpunkt ein-/ausgeschaltet wird.
     */
    public function getSettingKey(): string;

    /**
     * Menschenlesbarer Name (Deutsch) für das Einstellungs- und Hilfe-UI.
     */
    public function getLabel(): string;

    /**
     * Kurzbeschreibung des Protokolls für das Einstellungs-UI.
     */
    public function getDescription(): string;

    /**
     * `true` für HTTP-Endpunkte (Healthchecks, Uptime Kuma, Custom API, Webhook),
     * `false` für Hintergrund-/Pull-Adapter (z. B. E-Mail via IMAP).
     */
    public function isHttpEndpoint(): bool;
}
