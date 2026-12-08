<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use App\Domain\Entity\Device;

/**
 * Wertet den konfigurierten Standort-/Geräte-Scope (`scope_json`) eines Alarmierungskanals aus (T5.1).
 *
 * Unterstützte Modi:
 * - `all` (Standard bei `null`/leerem JSON): alle für den Benutzer sichtbaren Geräte
 * - `locations`: nur Geräte in den angegebenen `location_ids`
 * - `devices`: nur die explizit angegebenen `device_ids`
 */
final readonly class NotificationScope
{
    public const string MODE_ALL = 'all';
    public const string MODE_LOCATIONS = 'locations';
    public const string MODE_DEVICES = 'devices';

    /**
     * @param list<int> $locationIds
     * @param list<int> $deviceIds
     */
    public function __construct(
        public string $mode = self::MODE_ALL,
        public array $locationIds = [],
        public array $deviceIds = [],
    ) {
    }

    public static function all(): self
    {
        return new self(self::MODE_ALL, [], []);
    }

    public static function fromJson(?string $scopeJson): self
    {
        if ($scopeJson === null || trim($scopeJson) === '') {
            return self::all();
        }

        /** @var mixed $decoded */
        $decoded = json_decode($scopeJson, true);
        if (!is_array($decoded)) {
            return self::all();
        }

        /** @var array<string, mixed> $data */
        $data = $decoded;

        return self::fromArray($data);
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $locationIds = self::normalizeIdList($data['location_ids'] ?? null);
        $deviceIds = self::normalizeIdList($data['device_ids'] ?? null);

        $rawMode = isset($data['mode']) && is_string($data['mode']) ? strtolower(trim($data['mode'])) : '';
        if ($rawMode === self::MODE_LOCATIONS) {
            return new self(self::MODE_LOCATIONS, $locationIds, []);
        }
        if ($rawMode === self::MODE_DEVICES) {
            return new self(self::MODE_DEVICES, [], $deviceIds);
        }
        if ($rawMode === self::MODE_ALL) {
            return self::all();
        }

        // Kurzform ohne explizites `mode`-Feld
        if ($deviceIds !== []) {
            return new self(self::MODE_DEVICES, [], $deviceIds);
        }
        if ($locationIds !== []) {
            return new self(self::MODE_LOCATIONS, $locationIds, []);
        }

        return self::all();
    }

    public function matchesDevice(Device $device): bool
    {
        if ($this->mode === self::MODE_ALL) {
            return true;
        }

        if ($this->mode === self::MODE_LOCATIONS) {
            $locationId = $device->getLocation()->getId();

            return $locationId !== null && in_array($locationId, $this->locationIds, true);
        }

        if ($this->mode === self::MODE_DEVICES) {
            $deviceId = $device->getId();

            return $deviceId !== null && in_array($deviceId, $this->deviceIds, true);
        }

        return false;
    }

    public function toJson(): ?string
    {
        if ($this->mode === self::MODE_ALL) {
            return null;
        }

        $payload = $this->mode === self::MODE_LOCATIONS
            ? ['mode' => self::MODE_LOCATIONS, 'location_ids' => $this->locationIds]
            : ['mode' => self::MODE_DEVICES, 'device_ids' => $this->deviceIds];

        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : null;
    }

    /**
     * @return list<int>
     */
    private static function normalizeIdList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $ids = [];
        foreach ($raw as $item) {
            if (is_int($item) && $item > 0) {
                $ids[] = $item;
            } elseif (is_string($item) && preg_match('/^[1-9][0-9]*$/', trim($item)) === 1) {
                $ids[] = (int) trim($item);
            }
        }

        return array_values(array_unique($ids));
    }
}
