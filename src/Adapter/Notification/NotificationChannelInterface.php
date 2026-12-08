<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use InvalidArgumentException;

/**
 * Gemeinsamer Vertrag für alle modularen Benachrichtigungskanäle (ADR-10, T5.1–T5.3).
 *
 * Neue Kanäle implementieren genau dieses Interface und werden in `NotificationChannelRegistry`
 * registriert, sodass sie automatisch je Benutzer auswählbar und testbar sind.
 */
interface NotificationChannelInterface
{
    public function getType(): NotificationChannelType;

    /**
     * Menschenlesbarer Name (Deutsch) für das UI.
     */
    public function getLabel(): string;

    /**
     * Kurzbeschreibung des Kanals für das Einstellungs-UI.
     */
    public function getDescription(): string;

    /**
     * `true`, wenn dieser Kanal als automatischer E-Mail-Fallback dienen kann.
     */
    public function isFallbackCapable(): bool;

    /**
     * Validiert und normalisiert die kanalspezifische Konfiguration vor dem Verschlüsseln.
     *
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     *
     * @throws InvalidArgumentException bei ungültigen oder fehlenden Konfigurationsfeldern
     */
    public function validateConfig(array $config): array;

    /**
     * Sendet eine Nachricht über diesen Kanal anhand der entschlüsselten Kanal-Konfiguration.
     *
     * @param array<string, mixed> $decryptedConfig
     *
     * @throws NotificationDeliveryException bei Zustellfehler (löst ggf. automatischen E-Mail-Fallback aus)
     */
    public function send(array $decryptedConfig, NotificationMessage $message): void;
}
