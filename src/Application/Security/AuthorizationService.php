<?php

declare(strict_types=1);

namespace App\Application\Security;

use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Logging\AuditLogger;

/**
 * Zentraler Autorisierungsdienst der Service-Schicht (OWASP ASVS 5.0.0 V8.1–V8.3, V15.3.1, V15.3.3).
 *
 * Setzt die verbindliche Autorisierungsmatrix (`Admin` vs. `Viewer`) zentral durch:
 * - Funktions-Ebene (`V8.2.1`): Admin-Aktionen strikt auf `UserRole::Admin` begrenzt
 * - Objekt-Ebene / IDOR- & BOLA-Schutz (`V8.2.2`): Viewer sehen ausschließlich zugewiesene Standorte & Geräte
 * - Feld-Ebene / BOPLA-Schutz (`V8.2.3`, `V15.3.1`): `ping_key`, `ping_uuid`, `ping_token` & `filter_rules`
 *   werden für Viewer niemals ausgeliefert
 * - Mass-Assignment-Schutz (`V15.3.3`): Whitelist-Filterung erlaubter Eingabefelder
 * - Protokolliert jede Ablehnung im Sicherheits-Audit-Log (`V16.3.2`)
 */
final readonly class AuthorizationService
{
    public function __construct(
        private AuditLogger $auditLogger,
    ) {
    }

    public function isAdmin(User $user): bool
    {
        return $user->isActive() && $user->getRole() === UserRole::Admin;
    }

    public function assertAdmin(User $user, string $action, ?string $ipAddress = null): void
    {
        if (!$this->isAdmin($user)) {
            $this->deny($user, $action, 'admin_required', 'system', null, $ipAddress);
        }
    }

    /**
     * Prüft Lesezugriff auf einen Standort (IDOR-Schutz, ASVS V8.2.2).
     */
    public function canViewLocation(User $user, Location $location): bool
    {
        if (!$user->isActive()) {
            return false;
        }

        if ($user->getRole() === UserRole::Admin) {
            return true;
        }

        $targetLocationId = $location->getId();
        if ($targetLocationId === null) {
            return false;
        }

        foreach ($user->getLocations() as $assigned) {
            if ($assigned->getId() === $targetLocationId) {
                return true;
            }
        }

        return false;
    }

    public function assertCanViewLocation(User $user, Location $location, ?string $ipAddress = null): void
    {
        if (!$this->canViewLocation($user, $location)) {
            $this->deny(
                $user,
                'location.view',
                'location_not_assigned',
                'location',
                $location->getId() !== null ? (string) $location->getId() : null,
                $ipAddress,
            );
        }
    }

    public function canManageLocations(User $user): bool
    {
        return $this->isAdmin($user);
    }

    public function assertCanManageLocations(User $user, ?string $ipAddress = null): void
    {
        if (!$this->canManageLocations($user)) {
            $this->deny($user, 'location.manage', 'admin_required', 'location', null, $ipAddress);
        }
    }

    /**
     * Prüft Lesezugriff auf ein Gerät über dessen Standort-Zugehörigkeit (ASVS V8.2.2).
     */
    public function canViewDevice(User $user, Device $device): bool
    {
        return $this->canViewLocation($user, $device->getLocation());
    }

    public function assertCanViewDevice(User $user, Device $device, ?string $ipAddress = null): void
    {
        if (!$this->canViewDevice($user, $device)) {
            $this->deny(
                $user,
                'device.view',
                'device_location_not_assigned',
                'device',
                $device->getId() !== null ? (string) $device->getId() : null,
                $ipAddress,
            );
        }
    }

    public function canManageDevices(User $user): bool
    {
        return $this->isAdmin($user);
    }

    public function assertCanManageDevices(User $user, ?string $ipAddress = null): void
    {
        if (!$this->canManageDevices($user)) {
            $this->deny($user, 'device.manage', 'admin_required', 'device', null, $ipAddress);
        }
    }

    /**
     * Prüft, ob ein Benutzer einen Alarmierungskanal verwalten darf (nur eigene Kanäle!).
     */
    public function canManageNotificationChannel(User $user, NotificationChannel $channel): bool
    {
        if (!$user->isActive()) {
            return false;
        }

        return $user->getId() !== null && $channel->getUser()->getId() === $user->getId();
    }

    public function assertCanManageNotificationChannel(
        User $user,
        NotificationChannel $channel,
        ?string $ipAddress = null,
    ): void {
        if (!$this->canManageNotificationChannel($user, $channel)) {
            $this->deny(
                $user,
                'notification_channel.manage',
                'not_owner',
                'notification_channel',
                $channel->getId() !== null ? (string) $channel->getId() : null,
                $ipAddress,
            );
        }
    }

    /**
     * Prüft, ob ein Benutzer einen bestimmten Alarm-Scope (Standort-IDs) konfigurieren darf.
     *
     * @param list<int> $requestedLocationIds
     */
    public function canUseNotificationLocationScope(User $user, array $requestedLocationIds): bool
    {
        if (!$user->isActive()) {
            return false;
        }

        if ($user->getRole() === UserRole::Admin) {
            return true;
        }

        $allowedIds = $this->getAllowedLocationIds($user);
        foreach ($requestedLocationIds as $locationId) {
            if (!in_array($locationId, $allowedIds, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Prüft, ob ein Benutzer eine Sitzung widerrufen darf (eigene Session oder Admin).
     */
    public function canRevokeSession(User $actor, UserSession $targetSession): bool
    {
        if (!$actor->isActive()) {
            return false;
        }

        if ($actor->getRole() === UserRole::Admin) {
            return true;
        }

        return $actor->getId() !== null && $targetSession->getUser()->getId() === $actor->getId();
    }

    public function assertCanRevokeSession(User $actor, UserSession $targetSession, ?string $ipAddress = null): void
    {
        if (!$this->canRevokeSession($actor, $targetSession)) {
            $this->deny(
                $actor,
                'session.revoke',
                'not_owner_or_admin',
                'user_session',
                substr($targetSession->getId(), 0, 12),
                $ipAddress,
            );
        }
    }

    /**
     * Prüft, ob ein Benutzer einen Passkey verwalten/entfernen darf (nur eigene Passkeys).
     */
    public function canManagePasskey(User $actor, UserPasskey $passkey): bool
    {
        if (!$actor->isActive()) {
            return false;
        }

        return $actor->getId() !== null && $passkey->getUser()->getId() === $actor->getId();
    }

    public function assertCanManagePasskey(User $actor, UserPasskey $passkey, ?string $ipAddress = null): void
    {
        if (!$this->canManagePasskey($actor, $passkey)) {
            $this->deny(
                $actor,
                'passkey.manage',
                'not_owner',
                'user_passkey',
                $passkey->getId() !== null ? (string) $passkey->getId() : null,
                $ipAddress,
            );
        }
    }

    /**
     * Gibt alle für den Benutzer sichtbaren Standort-IDs zurück (`null` bedeutet Vollzugriff für Admin).
     *
     * @return list<int>|null
     */
    public function getAccessibleLocationIdsForQuery(User $user): ?array
    {
        if (!$user->isActive()) {
            return [];
        }

        if ($user->getRole() === UserRole::Admin) {
            return null;
        }

        return $this->getAllowedLocationIds($user);
    }

    /**
     * Feld-Level-Projektion für Standorte (BOPLA-Schutz, ASVS V8.2.3 & V15.3.1).
     *
     * `ping_key` wird ausschließlich für `Admin` ausgegeben und für `Viewer` vollständig entfernt.
     *
     * @return array<string, mixed>
     */
    public function projectLocationForUser(User $user, Location $location, ?string $ipAddress = null): array
    {
        $this->assertCanViewLocation($user, $location, $ipAddress);

        $data = [
            'id' => $location->getId(),
            'name' => $location->getName(),
            'is_paused' => $location->isPaused(),
            'paused_until' => $location->getPausedUntil()?->format('Y-m-d\TH:i:s\Z'),
            'created_at' => $location->getCreatedAt()->format('Y-m-d\TH:i:s\Z'),
            'updated_at' => $location->getUpdatedAt()->format('Y-m-d\TH:i:s\Z'),
        ];

        if ($this->isAdmin($user)) {
            $data['ping_key'] = $location->getPingKey();
        }

        return $data;
    }

    /**
     * Feld-Level-Projektion für Geräte (BOPLA-Schutz, ASVS V8.2.3 & V15.3.1).
     *
     * `ping_uuid`, `ping_token` und `filter_rules_json` werden ausschließlich für `Admin`
     * ausgeliefert und für `Viewer` strikt herausgefiltert.
     *
     * @return array<string, mixed>
     */
    public function projectDeviceForUser(User $user, Device $device, ?string $ipAddress = null): array
    {
        $this->assertCanViewDevice($user, $device, $ipAddress);

        $data = [
            'id' => $device->getId(),
            'location_id' => $device->getLocation()->getId(),
            'name' => $device->getName(),
            'placement' => $device->getPlacement(),
            'slug' => $device->getSlug(),
            'description' => $device->getDescription(),
            'schedule_type' => $device->getScheduleType()->value,
            'interval_seconds' => $device->getIntervalSeconds(),
            'cron_expression' => $device->getCronExpression(),
            'cron_timezone' => $device->getCronTimezone(),
            'grace_seconds' => $device->getGraceSeconds(),
            'status' => $device->getStatus()->value,
            'is_paused' => $device->isPaused(),
            'paused_until' => $device->getPausedUntil()?->format('Y-m-d\TH:i:s\Z'),
            'last_ping_at' => $device->getLastPingAt()?->format('Y-m-d\TH:i:s\Z'),
            'last_start_at' => $device->getLastStartAt()?->format('Y-m-d\TH:i:s\Z'),
            'last_status_change_at' => $device->getLastStatusChangeAt()?->format('Y-m-d\TH:i:s\Z'),
            'next_due_at' => $device->getNextDueAt()?->format('Y-m-d\TH:i:s\Z'),
            'last_metrics_json' => $device->getLastMetricsJson(),
        ];

        if ($this->isAdmin($user)) {
            $data['ping_uuid'] = $device->getPingUuid();
            $data['ping_token'] = $device->getPingToken();
            $data['filter_rules_json'] = $device->getFilterRulesJson();
            $data['last_alert_at'] = $device->getLastAlertAt()?->format('Y-m-d\TH:i:s\Z');
        }

        return $data;
    }

    /**
     * Mass-Assignment-Schutz (ASVS V15.3.3): Übernimmt ausschließlich explizit erlaubte Felder.
     *
     * @param array<string, mixed> $input
     * @param list<string> $allowedFields
     *
     * @return array<string, mixed>
     */
    public function filterAllowedInputFields(array $input, array $allowedFields): array
    {
        $allowedMap = array_flip($allowedFields);
        $filtered = [];

        foreach ($input as $key => $value) {
            if (isset($allowedMap[$key])) {
                $filtered[$key] = $value;
            }
        }

        return $filtered;
    }

    /**
     * @return list<int>
     */
    private function getAllowedLocationIds(User $user): array
    {
        $ids = [];
        foreach ($user->getLocations() as $location) {
            $id = $location->getId();
            if ($id !== null) {
                $ids[] = $id;
            }
        }

        return $ids;
    }

    private function deny(
        User $user,
        string $action,
        string $reason,
        string $targetType,
        ?string $targetId,
        ?string $ipAddress,
    ): never {
        $this->auditLogger->log(
            eventType: 'security.authz_denied',
            severity: AuditSeverity::Warning,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: $targetType,
            targetId: $targetId,
            details: [
                'action' => $action,
                'reason' => $reason,
                'role' => $user->getRole()->value,
            ],
        );

        throw new AuthorizationException('Zugriff verweigert.');
    }
}
