<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use App\Domain\Enum\NotificationChannelType;

/**
 * Eingabe-DTO zum Anlegen/Aktualisieren eines benutzerspezifischen Alarmierungskanals (`NotificationChannelService`).
 */
final readonly class NotificationChannelInput
{
    /**
     * @param array<string, mixed> $config Unverschlüsselte Kanal-Konfiguration (wird vor DB-Speicherung AEAD-verschlüsselt)
     * @param array<string, mixed>|null $scope Optionaler Standort-/Geräte-Scope
     */
    public function __construct(
        public NotificationChannelType $type,
        public string $label,
        public array $config,
        public bool $isEnabled = true,
        public bool $isFallbackEmail = false,
        public bool $notifyOnDown = true,
        public bool $notifyOnWarning = true,
        public bool $notifyOnUp = true,
        public int $repeatIntervalMinutes = 0,
        public ?array $scope = null,
    ) {
    }
}
