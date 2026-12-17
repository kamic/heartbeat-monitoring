<?php

declare(strict_types=1);

namespace App\Application\Service\Location;

use App\Application\Security\AuthorizationException;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Schedule\ScheduleService;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use RuntimeException;

/**
 * Domänen-Service für Standorte (`locations`, T3.1).
 *
 * Umgesetzte Anforderungen (ADR-08 & OWASP ASVS 5.0.0):
 * - Datenminimierung: Ein Standort speichert bewusst nur seinen Namen (keine Adressen/Koordinaten)
 * - V2.2.1 / V2.2.2: Strikte Eingabe- & Geschäftslogik-Validierung (Name, Pause-Ablaufzeitpunkt)
 * - V8.2.1 / V8.2.2: Admin-Pflicht für Schreibaktionen, Standort-IDOR-Schutz für Viewer
 * - V11.5.1: 128-Bit CSPRNG `ping_key` (22 Zeichen Base64Url) inkl. sofortiger Rotation
 */
final readonly class LocationService
{
    public const int NAME_MIN_LENGTH = 2;
    public const int NAME_MAX_LENGTH = 80;
    private const int MAX_KEY_GENERATION_ATTEMPTS = 5;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private AuthorizationService $authorizationService,
        private TokenGenerator $tokenGenerator,
        private AuditLogger $auditLogger,
        private ScheduleService $scheduleService = new ScheduleService(),
    ) {
    }

    /**
     * Liefert alle für den jeweiligen Benutzer sichtbaren Standorte (alphabetisch sortiert).
     *
     * @return list<Location>
     */
    public function listForUser(User $actor): array
    {
        $accessibleIds = $this->authorizationService->getAccessibleLocationIdsForQuery($actor);

        if ($accessibleIds === []) {
            return [];
        }

        if ($accessibleIds === null) {
            /** @var list<Location> $all */
            $all = $this->entityManager->getRepository(Location::class)->findBy([], ['name' => 'ASC']);

            return $all;
        }

        /** @var list<Location> $filtered */
        $filtered = $this->entityManager->createQueryBuilder()
            ->select('l')
            ->from(Location::class, 'l')
            ->where('l.id IN (:ids)')
            ->setParameter('ids', $accessibleIds)
            ->orderBy('l.name', 'ASC')
            ->getQuery()
            ->getResult();

        return $filtered;
    }

    /**
     * Lädt einen einzelnen Standort mit IDOR-Schutz (ASVS V8.2.2).
     *
     * Für Nicht-Admins wird vor dem DB-Lookup gegen die erlaubten Standort-IDs geprüft,
     * sodass keine Existenz-Enumeration fremder IDs möglich ist.
     */
    public function getForUser(User $actor, int $locationId, ?string $ipAddress = null): Location
    {
        $accessibleIds = $this->authorizationService->getAccessibleLocationIdsForQuery($actor);
        if ($accessibleIds !== null && !in_array($locationId, $accessibleIds, true)) {
            $this->auditLogger->log(
                eventType: 'security.authz_denied',
                severity: AuditSeverity::Warning,
                actorUserId: $actor->getId(),
                ipAddress: $ipAddress,
                targetType: 'location',
                targetId: (string) $locationId,
                details: [
                    'action' => 'location.view',
                    'reason' => 'location_not_assigned',
                    'role' => $actor->getRole()->value,
                ],
            );

            throw new AuthorizationException('Zugriff verweigert.');
        }

        $location = $this->entityManager->find(Location::class, $locationId);
        if (!$location instanceof Location) {
            throw new LocationNotFoundException();
        }

        $this->authorizationService->assertCanViewLocation($actor, $location, $ipAddress);

        return $location;
    }

    /**
     * Sucht einen Standort anhand seines 128-Bit-`ping_key` (z. B. für Slug-Heartbeats).
     */
    public function findByPingKey(string $pingKey): ?Location
    {
        $trimmed = trim($pingKey);
        if (preg_match('/^[A-Za-z0-9_-]{22,64}$/', $trimmed) !== 1) {
            return null;
        }

        $location = $this->entityManager->getRepository(Location::class)->findOneBy(['pingKey' => $trimmed]);

        return $location instanceof Location ? $location : null;
    }

    /**
     * Legt einen neuen Standort mit eindeutigem 128-Bit-CSPRNG-`ping_key` an (nur Admin).
     */
    public function create(
        User $actor,
        string $name,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Location {
        $this->authorizationService->assertCanManageLocations($actor, $ipAddress);

        $cleanName = $this->validateAndNormalizeName($name, null);
        $utcNow = $this->toUtc($now);
        $pingKey = $this->generateUniquePingKey();

        $location = new Location($cleanName, $pingKey, $utcNow);
        $this->entityManager->persist($location);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'location.created',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'location',
            targetId: $location->getId() !== null ? (string) $location->getId() : null,
            details: ['name' => $location->getName()],
            occurredAt: $utcNow,
        );

        return $location;
    }

    /**
     * Aktualisiert den Namen eines bestehenden Standorts (nur Admin).
     */
    public function update(
        User $actor,
        int $locationId,
        string $name,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Location {
        $this->authorizationService->assertCanManageLocations($actor, $ipAddress);

        $location = $this->findOrFail($locationId);
        $cleanName = $this->validateAndNormalizeName($name, $locationId);
        $utcNow = $this->toUtc($now);

        $previousName = $location->getName();
        $location->setName($cleanName, $utcNow);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'location.updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'location',
            targetId: (string) $locationId,
            details: [
                'previous_name' => $previousName,
                'name' => $location->getName(),
            ],
            occurredAt: $utcNow,
        );

        return $location;
    }

    /**
     * Rotiert den 128-Bit-`ping_key` eines Standorts sofort; der bisherige Key wird unmittelbar ungültig (ASVS V11.5.1).
     */
    public function rotatePingKey(
        User $actor,
        int $locationId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Location {
        $this->authorizationService->assertCanManageLocations($actor, $ipAddress);

        $location = $this->findOrFail($locationId);
        $utcNow = $this->toUtc($now);
        $previousKey = $location->getPingKey();
        $newKey = $this->generateUniquePingKey($previousKey);

        $location->rotatePingKey($newKey, $utcNow);
        $this->entityManager->flush();

        // Niemals den Klartext-Ping-Key ins Audit-Log schreiben (ASVS V16.2.5)
        $this->auditLogger->log(
            eventType: 'location.ping_key.rotated',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'location',
            targetId: (string) $locationId,
            details: ['name' => $location->getName()],
            occurredAt: $utcNow,
        );

        return $location;
    }

    /**
     * Aktiviert oder beendet den Standort-Pause-/Wartungsmodus (optional zeitlich begrenzt bis `pausedUntil`).
     */
    public function setPause(
        User $actor,
        int $locationId,
        bool $paused,
        ?DateTimeImmutable $pausedUntil,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Location {
        $this->authorizationService->assertCanManageLocations($actor, $ipAddress);

        $location = $this->findOrFail($locationId);
        $utcNow = $this->toUtc($now);
        $utcPausedUntil = null;

        if ($paused && $pausedUntil !== null) {
            $utcPausedUntil = $pausedUntil->setTimezone(new DateTimeZone('UTC'));
            if ($utcPausedUntil <= $utcNow) {
                throw new LocationValidationException([
                    'Der Ablaufzeitpunkt der Pause muss in der Zukunft liegen.',
                ]);
            }
        }

        $wasPaused = $this->isEffectivelyPaused($location, $utcNow);
        $location->setPause($paused, $utcPausedUntil, $utcNow);
        if ($wasPaused && !$paused) {
            /** @var list<Device> $devices */
            $devices = $this->entityManager->getRepository(Device::class)->findBy([
                'location' => $location,
                'isPaused' => false,
            ]);
            foreach ($devices as $device) {
                $nextDueAt = $device->getNextDueAt();
                if (
                    $device->getLastPingAt() !== null
                    && $device->getStatus() !== DeviceStatus::Down
                    && $nextDueAt !== null
                    && $nextDueAt->setTimezone(new DateTimeZone('UTC')) <= $utcNow
                ) {
                    $device->setNextDueAt($this->scheduleService->calculateNextDueAtForDevice($device, $utcNow));
                }
            }
        }
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: $paused ? 'location.paused' : 'location.resumed',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'location',
            targetId: (string) $locationId,
            details: [
                'name' => $location->getName(),
                'is_paused' => $location->isPaused(),
                'paused_until' => $location->getPausedUntil()?->format('Y-m-d\TH:i:s\Z'),
            ],
            occurredAt: $utcNow,
        );

        return $location;
    }

    /**
     * Prüft, ob ein Standort zum gegebenen Zeitpunkt effektiv pausiert ist (berücksichtigt `paused_until`).
     */
    public function isEffectivelyPaused(Location $location, ?DateTimeImmutable $now = null): bool
    {
        if (!$location->isPaused()) {
            return false;
        }

        $pausedUntil = $location->getPausedUntil();
        if ($pausedUntil === null) {
            return true;
        }

        $utcNow = $this->toUtc($now);

        return $pausedUntil->setTimezone(new DateTimeZone('UTC')) > $utcNow;
    }

    /**
     * Löscht einen Standort inkl. abhängiger Geräte & Zuweisungen (nur Admin).
     */
    public function delete(
        User $actor,
        int $locationId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertCanManageLocations($actor, $ipAddress);

        $location = $this->findOrFail($locationId);
        $utcNow = $this->toUtc($now);
        $locationName = $location->getName();
        $deviceCount = $this->entityManager->getRepository(Device::class)->count(['location' => $location]);

        $this->entityManager->remove($location);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'location.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'location',
            targetId: (string) $locationId,
            details: [
                'name' => $locationName,
                'deleted_devices_count' => $deviceCount,
            ],
            occurredAt: $utcNow,
        );
    }

    private function findOrFail(int $locationId): Location
    {
        $location = $this->entityManager->find(Location::class, $locationId);
        if (!$location instanceof Location) {
            throw new LocationNotFoundException();
        }

        return $location;
    }

    private function validateAndNormalizeName(string $rawName, ?int $excludeLocationId): string
    {
        $cleanName = trim($rawName);
        $errors = [];

        if (preg_match('/[\x00-\x1F\x7F]/', $cleanName) === 1) {
            $errors[] = 'Der Standortname darf keine Steuerzeichen oder Zeilenumbrüche enthalten.';
        }

        $length = mb_strlen($cleanName, 'UTF-8');
        if ($length < self::NAME_MIN_LENGTH || $length > self::NAME_MAX_LENGTH) {
            $errors[] = sprintf(
                'Der Standortname muss zwischen %d und %d Zeichen lang sein.',
                self::NAME_MIN_LENGTH,
                self::NAME_MAX_LENGTH,
            );
        }

        if ($errors === [] && $this->isDuplicateName($cleanName, $excludeLocationId)) {
            $errors[] = 'Ein Standort mit diesem Namen existiert bereits.';
        }

        if ($errors !== []) {
            throw new LocationValidationException($errors);
        }

        return $cleanName;
    }

    private function isDuplicateName(string $name, ?int $excludeLocationId): bool
    {
        $qb = $this->entityManager->createQueryBuilder()
            ->select('COUNT(l.id)')
            ->from(Location::class, 'l')
            ->where('LOWER(l.name) = :lowerName')
            ->setParameter('lowerName', mb_strtolower($name, 'UTF-8'));

        if ($excludeLocationId !== null) {
            $qb->andWhere('l.id != :excludeId')
                ->setParameter('excludeId', $excludeLocationId);
        }

        return (int) $qb->getQuery()->getSingleScalarResult() > 0;
    }

    private function generateUniquePingKey(?string $mustDifferFrom = null): string
    {
        $repo = $this->entityManager->getRepository(Location::class);

        for ($attempt = 0; $attempt < self::MAX_KEY_GENERATION_ATTEMPTS; $attempt++) {
            $candidate = $this->tokenGenerator->generatePingKey();
            if ($mustDifferFrom !== null && hash_equals($mustDifferFrom, $candidate)) {
                continue;
            }

            if ($repo->findOneBy(['pingKey' => $candidate]) === null) {
                return $candidate;
            }
        }

        throw new RuntimeException('Konnte keinen eindeutigen Standort-Ping-Key erzeugen.');
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
