<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Application\Security\AuthorizationException;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\Schedule\ScheduleValidationException;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\ScheduleType;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use RuntimeException;

/**
 * Domänen-Service für überwachte Geräte / Checks (`devices`, T3.3).
 *
 * Umgesetzte Anforderungen (OWASP ASVS 5.0.0 V2.2.1–V2.2.3, V8.2.2, V11.5.1, V15.3.3):
 * - CRUD mit Name, Aufstellort, Beschreibung, Zeitplan (Simple/Cron), Grace Time & Filter-Regeln
 * - Auto-Slug-Generator inkl. Umlaut-Normalisierung (`ä→ae`, `ö→oe`, `ü→ue`, `ß→ss`) & Dubletten-Auflösung (`-2`, `-3`)
 * - Eindeutige RFC-4122-UUIDv4 (`ping_uuid`) + 128-Bit-CSPRNG-`ping_token` inkl. Rotation
 * - Pause-/Wartungsmodus (Gerät + übergeordneter Standort kombiniert in `isEffectivelyPaused()`)
 * - IDOR-Schutz (Viewer sehen nur Geräte zugewiesener Standorte, keine Existenz-Enumeration)
 */
final readonly class DeviceService
{
    public const int NAME_MIN_LENGTH = 2;
    public const int NAME_MAX_LENGTH = 100;
    public const int PLACEMENT_MAX_LENGTH = 100;
    public const int DESCRIPTION_MAX_LENGTH = 4000;
    private const int MAX_TOKEN_GENERATION_ATTEMPTS = 5;
    private const int MAX_KEYWORDS_PER_RULE = 20;
    private const int MAX_KEYWORD_LENGTH = 120;
    private const int MAX_ALLOWED_SENDERS = 50;

    /** @var list<string> */
    private const array ALLOWED_FILTER_RULE_KEYS = [
        'only_post',
        'subject_keywords_fail',
        'subject_keywords_success',
        'subject_keywords_start',
        'body_keywords_fail',
        'body_keywords_success',
        'body_keywords_start',
        'allowed_senders',
    ];

    /** @var list<string> */
    private const array KEYWORD_LIST_KEYS = [
        'subject_keywords_fail',
        'subject_keywords_success',
        'subject_keywords_start',
        'body_keywords_fail',
        'body_keywords_success',
        'body_keywords_start',
    ];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private AuthorizationService $authorizationService,
        private ScheduleService $scheduleService,
        private TokenGenerator $tokenGenerator,
        private SlugGenerator $slugGenerator,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Liefert alle für den Benutzer sichtbaren Geräte (optional gefiltert auf einen Standort).
     *
     * @return list<Device>
     */
    public function listForUser(User $actor, ?int $locationId = null, ?string $ipAddress = null): array
    {
        $accessibleLocationIds = $this->authorizationService->getAccessibleLocationIdsForQuery($actor);

        if ($locationId !== null && $accessibleLocationIds !== null && !in_array($locationId, $accessibleLocationIds, true)) {
            $this->denyDeviceAccess($actor, 'device.list', 'location_not_assigned', (string) $locationId, $ipAddress);
        }

        if ($accessibleLocationIds === []) {
            return [];
        }

        $qb = $this->entityManager->createQueryBuilder()
            ->select('d')
            ->from(Device::class, 'd')
            ->join('d.location', 'l')
            ->orderBy('l.name', 'ASC')
            ->addOrderBy('d.name', 'ASC');

        if ($locationId !== null) {
            $qb->andWhere('l.id = :locationId')
                ->setParameter('locationId', $locationId);
        } elseif ($accessibleLocationIds !== null) {
            $qb->andWhere('l.id IN (:locationIds)')
                ->setParameter('locationIds', $accessibleLocationIds);
        }

        /** @var list<Device> $devices */
        $devices = $qb->getQuery()->getResult();

        return $devices;
    }

    /**
     * Lädt ein einzelnes Gerät mit striktem IDOR-Schutz (ASVS V8.2.2).
     *
     * Für Nicht-Admins wird auch bei nicht-existenten IDs ein 403 (`AuthorizationException`) ausgelöst,
     * um Existenz-Enumeration zu verhindern.
     */
    public function getForUser(User $actor, int $deviceId, ?string $ipAddress = null): Device
    {
        $device = $this->entityManager->find(Device::class, $deviceId);
        if (!$device instanceof Device) {
            if (!$this->authorizationService->isAdmin($actor)) {
                $this->denyDeviceAccess($actor, 'device.view', 'device_location_not_assigned', (string) $deviceId, $ipAddress);
            }

            throw new DeviceNotFoundException();
        }

        $this->authorizationService->assertCanViewDevice($actor, $device, $ipAddress);

        return $device;
    }

    /**
     * Sucht ein Gerät über seine RFC-4122-UUIDv4 (für Healthchecks.io-Adapter).
     */
    public function findByPingUuid(string $pingUuid): ?Device
    {
        $normalized = strtolower(trim($pingUuid));
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $normalized) !== 1) {
            return null;
        }

        $device = $this->entityManager->getRepository(Device::class)->findOneBy(['pingUuid' => $normalized]);

        return $device instanceof Device ? $device : null;
    }

    /**
     * Sucht ein Gerät über seinen 128-Bit-`ping_token` (für Push-, Custom-JSON-, Webhook- & IMAP-Adapter).
     */
    public function findByPingToken(string $pingToken): ?Device
    {
        $trimmed = trim($pingToken);
        if (preg_match('/^[A-Za-z0-9_-]{22,64}$/', $trimmed) !== 1) {
            return null;
        }

        $device = $this->entityManager->getRepository(Device::class)->findOneBy(['pingToken' => $trimmed]);

        return $device instanceof Device ? $device : null;
    }

    /**
     * Sucht ein Gerät über Standort-`ping_key` und Geräte-`slug` (für `/ping/{ping_key}/{slug}`).
     */
    public function findByLocationPingKeyAndSlug(string $pingKey, string $slug): ?Device
    {
        $cleanKey = trim($pingKey);
        $cleanSlug = strtolower(trim($slug));

        if (preg_match('/^[A-Za-z0-9_-]{22,64}$/', $cleanKey) !== 1 || !$this->slugGenerator->isValidSlug($cleanSlug)) {
            return null;
        }

        $result = $this->entityManager->createQueryBuilder()
            ->select('d')
            ->from(Device::class, 'd')
            ->join('d.location', 'l')
            ->where('l.pingKey = :pingKey')
            ->andWhere('d.slug = :slug')
            ->setParameter('pingKey', $cleanKey)
            ->setParameter('slug', $cleanSlug)
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult();

        return $result instanceof Device ? $result : null;
    }

    /**
     * Berechnet einen Slug-Vorschlag inkl. Dubletten-Hinweis für das Live-Formular (T6.4).
     *
     * @return array{base_slug: string, suggested_slug: string, is_duplicate: bool}
     */
    public function suggestSlug(User $actor, int $locationId, string $name, ?int $excludeDeviceId = null, ?string $ipAddress = null): array
    {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $location = $this->entityManager->find(Location::class, $locationId);
        if (!$location instanceof Location) {
            throw new DeviceValidationException(['Der ausgewählte Standort wurde nicht gefunden.']);
        }

        $baseSlug = $this->slugGenerator->generate($name);
        $isDuplicate = $this->slugExistsInLocation($location, $baseSlug, $excludeDeviceId);
        $suggested = $this->slugGenerator->resolveUnique(
            $baseSlug,
            fn (string $candidate): bool => $this->slugExistsInLocation($location, $candidate, $excludeDeviceId),
        );

        return [
            'base_slug' => $baseSlug,
            'suggested_slug' => $suggested,
            'is_duplicate' => $isDuplicate,
        ];
    }

    /**
     * Legt ein neues überwachtes Gerät mit eindeutiger UUIDv4, 128-Bit-`ping_token` und Auto-Slug an (nur Admin).
     */
    public function create(
        User $actor,
        DeviceInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Device {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $validated = $this->validateInput($input, null);
        $utcNow = $this->toUtc($now);

        $pingUuid = $this->generateUniquePingUuid();
        $pingToken = $this->generateUniquePingToken();

        $device = new Device(
            location: $validated['location'],
            name: $validated['name'],
            slug: $validated['slug'],
            pingUuid: $pingUuid,
            pingToken: $pingToken,
            now: $utcNow,
        );
        $device->setPlacement($validated['placement'], $utcNow);
        $device->setDescription($validated['description'], $utcNow);
        $device->setFilterRulesJson($validated['filterRulesJson'], $utcNow);

        if ($validated['scheduleType'] === ScheduleType::Simple) {
            $device->configureSimpleSchedule($validated['intervalSeconds'] ?? 3600, $validated['graceSeconds'], $utcNow);
        } else {
            $device->configureCronSchedule(
                $validated['cronExpression'] ?? '0 * * * *',
                $validated['cronTimezone'],
                $validated['graceSeconds'],
                $utcNow,
            );
        }

        $this->entityManager->persist($device);
        $this->entityManager->flush();

        // Niemals ping_uuid oder ping_token im Audit-Log protokollieren (ASVS V16.2.5)
        $this->auditLogger->log(
            eventType: 'device.created',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: $device->getId() !== null ? (string) $device->getId() : null,
            details: [
                'location_id' => $validated['location']->getId(),
                'name' => $device->getName(),
                'slug' => $device->getSlug(),
                'schedule_type' => $device->getScheduleType()->value,
            ],
            occurredAt: $utcNow,
        );

        return $device;
    }

    /**
     * Aktualisiert ein bestehendes Gerät (nur Admin) und berechnet `next_due_at` bei aktivem Ping-Verlauf neu.
     */
    public function update(
        User $actor,
        int $deviceId,
        DeviceInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Device {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $device = $this->findOrFail($deviceId);
        $validated = $this->validateInput($input, $deviceId);
        $utcNow = $this->toUtc($now);

        $device->setLocation($validated['location'], $utcNow);
        $device->setName($validated['name'], $utcNow);
        $device->setPlacement($validated['placement'], $utcNow);
        $device->setSlug($validated['slug'], $utcNow);
        $device->setDescription($validated['description'], $utcNow);
        $device->setFilterRulesJson($validated['filterRulesJson'], $utcNow);

        if ($validated['scheduleType'] === ScheduleType::Simple) {
            $device->configureSimpleSchedule($validated['intervalSeconds'] ?? 3600, $validated['graceSeconds'], $utcNow);
        } else {
            $device->configureCronSchedule(
                $validated['cronExpression'] ?? '0 * * * *',
                $validated['cronTimezone'],
                $validated['graceSeconds'],
                $utcNow,
            );
        }

        // Wenn bereits Pings eingegangen sind, `next_due_at` auf Basis des letzten Pings aktualisieren
        if ($device->getLastPingAt() !== null) {
            $device->setNextDueAt($this->scheduleService->calculateNextDueAtForDevice($device, $device->getLastPingAt()));
        }

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'device.updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: (string) $deviceId,
            details: [
                'location_id' => $validated['location']->getId(),
                'name' => $device->getName(),
                'slug' => $device->getSlug(),
                'schedule_type' => $device->getScheduleType()->value,
            ],
            occurredAt: $utcNow,
        );

        return $device;
    }

    /**
     * Rotiert den 128-Bit-`ping_token` eines Geräts sofort (alter Token wird unmittelbar ungültig, ASVS V11.5.1).
     */
    public function rotatePingToken(
        User $actor,
        int $deviceId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Device {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $device = $this->findOrFail($deviceId);
        $utcNow = $this->toUtc($now);
        $newToken = $this->generateUniquePingToken($device->getPingToken());

        $device->rotatePingToken($newToken, $utcNow);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'device.ping_token.rotated',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: (string) $deviceId,
            details: ['name' => $device->getName()],
            occurredAt: $utcNow,
        );

        return $device;
    }

    /**
     * Aktiviert oder beendet den Geräte-Pause-/Wartungsmodus (optional mit Ablaufzeitpunkt).
     */
    public function setPause(
        User $actor,
        int $deviceId,
        bool $paused,
        ?DateTimeImmutable $pausedUntil,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): Device {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $device = $this->findOrFail($deviceId);
        $utcNow = $this->toUtc($now);
        $utcPausedUntil = null;

        if ($paused && $pausedUntil !== null) {
            $utcPausedUntil = $pausedUntil->setTimezone(new DateTimeZone('UTC'));
            if ($utcPausedUntil <= $utcNow) {
                throw new DeviceValidationException(['Der Ablaufzeitpunkt der Pause muss in der Zukunft liegen.']);
            }
        }

        $wasEffectivelyPaused = $this->isEffectivelyPaused($device, $utcNow);
        $device->setPause($paused, $utcPausedUntil, $utcNow);
        if ($wasEffectivelyPaused && !$paused && !$this->isEffectivelyPaused($device, $utcNow)) {
            $this->refreshNextDueAtAfterResume($device, $utcNow);
        }
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: $paused ? 'device.paused' : 'device.resumed',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: (string) $deviceId,
            details: [
                'name' => $device->getName(),
                'is_paused' => $device->isPaused(),
                'paused_until' => $device->getPausedUntil()?->format('Y-m-d\TH:i:s\Z'),
            ],
            occurredAt: $utcNow,
        );

        return $device;
    }

    /**
     * Berechnet `next_due_at` ab `$utcNow` neu, wenn ein zuvor pausiertes Gerät mit abgelaufener Fälligkeit
     * wieder aktiviert wird (verhindert sofortige Fehlalarme nach Wartungsfenstern, ASVS V2.3.1).
     */
    public function refreshNextDueAtAfterResume(Device $device, DateTimeImmutable $utcNow): bool
    {
        if ($device->getLastPingAt() === null || $device->getStatus() === DeviceStatus::Down) {
            return false;
        }

        $nextDueAt = $device->getNextDueAt();
        if ($nextDueAt === null || $nextDueAt->setTimezone(new DateTimeZone('UTC')) > $utcNow) {
            return false;
        }

        $device->setNextDueAt($this->scheduleService->calculateNextDueAtForDevice($device, $utcNow));

        return true;
    }

    /**
     * Prüft, ob ein Gerät selbst ODER sein übergeordneter Standort effektiv pausiert ist.
     */
    public function isEffectivelyPaused(Device $device, ?DateTimeImmutable $now = null): bool
    {
        $utcNow = $this->toUtc($now);

        if ($device->isPaused()) {
            $deviceUntil = $device->getPausedUntil();
            if ($deviceUntil === null || $deviceUntil->setTimezone(new DateTimeZone('UTC')) > $utcNow) {
                return true;
            }
        }

        $location = $device->getLocation();
        if ($location->isPaused()) {
            $locUntil = $location->getPausedUntil();
            if ($locUntil === null || $locUntil->setTimezone(new DateTimeZone('UTC')) > $utcNow) {
                return true;
            }
        }

        return false;
    }

    /**
     * Löscht ein Gerät (nur Admin).
     */
    public function delete(
        User $actor,
        int $deviceId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $device = $this->findOrFail($deviceId);
        $utcNow = $this->toUtc($now);
        $deviceName = $device->getName();
        $locationId = $device->getLocation()->getId();

        $this->entityManager->remove($device);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'device.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: (string) $deviceId,
            details: [
                'location_id' => $locationId,
                'name' => $deviceName,
            ],
            occurredAt: $utcNow,
        );
    }

    /**
     * @return array{
     *     location: Location,
     *     name: string,
     *     placement: ?string,
     *     slug: string,
     *     description: ?string,
     *     scheduleType: ScheduleType,
     *     intervalSeconds: ?int,
     *     cronExpression: ?string,
     *     cronTimezone: string,
     *     graceSeconds: int,
     *     filterRulesJson: ?string
     * }
     */
    private function validateInput(DeviceInput $input, ?int $excludeDeviceId): array
    {
        $errors = [];

        $location = $this->entityManager->find(Location::class, $input->locationId);
        if (!$location instanceof Location) {
            $errors[] = 'Der ausgewählte Standort wurde nicht gefunden.';
        }

        // Name (Pflicht, 2..100 Zeichen, keine Steuerzeichen)
        $cleanName = trim($input->name);
        if (preg_match('/[\x00-\x1F\x7F]/', $cleanName) === 1) {
            $errors[] = 'Der Gerätename darf keine Steuerzeichen oder Zeilenumbrüche enthalten.';
        }
        $nameLen = mb_strlen($cleanName, 'UTF-8');
        if ($nameLen < self::NAME_MIN_LENGTH || $nameLen > self::NAME_MAX_LENGTH) {
            $errors[] = sprintf(
                'Der Gerätename muss zwischen %d und %d Zeichen lang sein.',
                self::NAME_MIN_LENGTH,
                self::NAME_MAX_LENGTH,
            );
        }

        // Aufstellort (optional, max. 100 Zeichen, keine Steuerzeichen)
        $cleanPlacement = $input->placement !== null ? trim($input->placement) : null;
        if ($cleanPlacement === '') {
            $cleanPlacement = null;
        }
        if ($cleanPlacement !== null) {
            if (preg_match('/[\x00-\x1F\x7F]/', $cleanPlacement) === 1) {
                $errors[] = 'Der Aufstellort darf keine Steuerzeichen oder Zeilenumbrüche enthalten.';
            } elseif (mb_strlen($cleanPlacement, 'UTF-8') > self::PLACEMENT_MAX_LENGTH) {
                $errors[] = sprintf('Der Aufstellort darf maximal %d Zeichen lang sein.', self::PLACEMENT_MAX_LENGTH);
            }
        }

        // Beschreibung (optional, max. 4000 Zeichen, Zeilenumbrüche erlaubt, NUL/sonstige Steuerzeichen verboten)
        $cleanDescription = $input->description !== null
            ? trim(str_replace(["\r\n", "\r"], "\n", $input->description))
            : null;
        if ($cleanDescription === '') {
            $cleanDescription = null;
        }
        if ($cleanDescription !== null) {
            if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $cleanDescription) === 1) {
                $errors[] = 'Die Beschreibung enthält unzulässige Steuerzeichen.';
            } elseif (mb_strlen($cleanDescription, 'UTF-8') > self::DESCRIPTION_MAX_LENGTH) {
                $errors[] = sprintf('Die Beschreibung darf maximal %d Zeichen lang sein.', self::DESCRIPTION_MAX_LENGTH);
            }
        }

        // Slug: manuell angegeben -> strikt prüfen; leer -> Auto-Slug mit Dubletten-Auflösung (-2, -3)
        $resolvedSlug = '';
        $rawSlug = $input->slug !== null ? strtolower(trim($input->slug)) : '';
        if ($rawSlug !== '') {
            if (!$this->slugGenerator->isValidSlug($rawSlug)) {
                $errors[] = 'Der Slug darf nur Kleinbuchstaben (a-z), Ziffern (0-9) und Bindestriche enthalten (max. 80 Zeichen).';
            } elseif ($location instanceof Location && $this->slugExistsInLocation($location, $rawSlug, $excludeDeviceId)) {
                $errors[] = 'Dieser Slug ist an diesem Standort bereits vergeben.';
            } else {
                $resolvedSlug = $rawSlug;
            }
        } elseif ($location instanceof Location && $cleanName !== '') {
            $baseSlug = $this->slugGenerator->generate($cleanName);
            $resolvedSlug = $this->slugGenerator->resolveUnique(
                $baseSlug,
                fn (string $candidate): bool => $this->slugExistsInLocation($location, $candidate, $excludeDeviceId),
            );
        }

        // Zeitplan & Grace Time über ScheduleService validieren
        $normalizedCron = null;
        $cleanTimezone = ScheduleService::DEFAULT_TIMEZONE;
        try {
            $this->scheduleService->validateSchedule(
                $input->scheduleType,
                $input->intervalSeconds,
                $input->cronExpression,
                $input->cronTimezone,
                $input->graceSeconds,
            );
            if ($input->scheduleType === ScheduleType::Cron) {
                $normalizedCron = $this->scheduleService->validateCronExpression($input->cronExpression ?? '', $input->cronTimezone);
                $cleanTimezone = $this->scheduleService->validateTimezone($input->cronTimezone);
            }
        } catch (ScheduleValidationException $e) {
            array_push($errors, ...$e->getErrors());
        }

        // Filter-Regeln validieren & serialisieren
        $filterRulesJson = $this->validateAndEncodeFilterRules($input->filterRules, $errors);

        if ($errors !== [] || !$location instanceof Location) {
            throw new DeviceValidationException($errors !== [] ? $errors : ['Ungültige Gerätedaten.']);
        }

        return [
            'location' => $location,
            'name' => $cleanName,
            'placement' => $cleanPlacement,
            'slug' => $resolvedSlug,
            'description' => $cleanDescription,
            'scheduleType' => $input->scheduleType,
            'intervalSeconds' => $input->scheduleType === ScheduleType::Simple ? $input->intervalSeconds : null,
            'cronExpression' => $normalizedCron,
            'cronTimezone' => $cleanTimezone,
            'graceSeconds' => $input->graceSeconds,
            'filterRulesJson' => $filterRulesJson,
        ];
    }

    /**
     * Validiert und normalisiert die optionalen Ping-Filter-Regeln (Whitelist-Schema für T3.4).
     *
     * @param array<string, mixed>|null $rules
     * @param list<string> $errors
     */
    private function validateAndEncodeFilterRules(?array $rules, array &$errors): ?string
    {
        if ($rules === null || $rules === []) {
            return null;
        }

        $unknownKeys = array_diff(array_keys($rules), self::ALLOWED_FILTER_RULE_KEYS);
        if ($unknownKeys !== []) {
            $errors[] = 'Unbekannte Schlüssel in filter_rules angegeben.';

            return null;
        }

        $normalized = [];

        if (array_key_exists('only_post', $rules)) {
            if (!is_bool($rules['only_post'])) {
                $errors[] = 'filter_rules.only_post muss ein Wahrheitswert (Boolean) sein.';
            } elseif ($rules['only_post']) {
                $normalized['only_post'] = true;
            }
        }

        foreach (self::KEYWORD_LIST_KEYS as $key) {
            if (!array_key_exists($key, $rules)) {
                continue;
            }

            $list = $rules[$key];
            if (!is_array($list)) {
                $errors[] = sprintf('filter_rules.%s muss eine Liste von Schlüsselwörtern sein.', $key);
                continue;
            }

            $cleanList = [];
            foreach ($list as $item) {
                if (!is_string($item)) {
                    $errors[] = sprintf('filter_rules.%s darf nur Zeichenketten enthalten.', $key);
                    break;
                }
                $trimmed = trim($item);
                if ($trimmed === '') {
                    continue;
                }
                if (preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1 || mb_strlen($trimmed, 'UTF-8') > self::MAX_KEYWORD_LENGTH) {
                    $errors[] = sprintf('Schlüsselwort in filter_rules.%s ist ungültig oder zu lang (max. %d Zeichen).', $key, self::MAX_KEYWORD_LENGTH);
                    break;
                }
                $cleanList[] = $trimmed;
            }

            $cleanList = array_values(array_unique($cleanList));
            if (count($cleanList) > self::MAX_KEYWORDS_PER_RULE) {
                $errors[] = sprintf('filter_rules.%s darf maximal %d Einträge enthalten.', $key, self::MAX_KEYWORDS_PER_RULE);
                continue;
            }

            if ($cleanList !== []) {
                $normalized[$key] = $cleanList;
            }
        }

        if (array_key_exists('allowed_senders', $rules)) {
            $senders = $rules['allowed_senders'];
            if (!is_array($senders)) {
                $errors[] = 'filter_rules.allowed_senders muss eine Liste von Absendern sein.';
            } else {
                $cleanSenders = [];
                foreach ($senders as $sender) {
                    if (!is_string($sender)) {
                        $errors[] = 'filter_rules.allowed_senders darf nur Zeichenketten enthalten.';
                        break;
                    }
                    $trimmed = strtolower(trim($sender));
                    if ($trimmed === '') {
                        continue;
                    }
                    $isEmail = filter_var($trimmed, FILTER_VALIDATE_EMAIL) !== false;
                    $isDomain = preg_match('/^@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/', $trimmed) === 1;
                    if (preg_match('/[\r\n\x00]/', $trimmed) === 1 || (!$isEmail && !$isDomain)) {
                        $errors[] = 'Ungültiger Absender in filter_rules.allowed_senders (erlaubt: E-Mail oder @domain.tld).';
                        break;
                    }
                    $cleanSenders[] = $trimmed;
                }

                $cleanSenders = array_values(array_unique($cleanSenders));
                if (count($cleanSenders) > self::MAX_ALLOWED_SENDERS) {
                    $errors[] = sprintf('filter_rules.allowed_senders darf maximal %d Einträge enthalten.', self::MAX_ALLOWED_SENDERS);
                } elseif ($cleanSenders !== []) {
                    $normalized['allowed_senders'] = $cleanSenders;
                }
            }
        }

        if ($normalized === []) {
            return null;
        }

        $encoded = json_encode($normalized, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : null;
    }

    private function slugExistsInLocation(Location $location, string $slug, ?int $excludeDeviceId): bool
    {
        $qb = $this->entityManager->createQueryBuilder()
            ->select('COUNT(d.id)')
            ->from(Device::class, 'd')
            ->where('d.location = :location')
            ->andWhere('d.slug = :slug')
            ->setParameter('location', $location)
            ->setParameter('slug', $slug);

        if ($excludeDeviceId !== null) {
            $qb->andWhere('d.id != :excludeId')
                ->setParameter('excludeId', $excludeDeviceId);
        }

        return (int) $qb->getQuery()->getSingleScalarResult() > 0;
    }

    private function generateUniquePingUuid(): string
    {
        $repo = $this->entityManager->getRepository(Device::class);

        for ($attempt = 0; $attempt < self::MAX_TOKEN_GENERATION_ATTEMPTS; $attempt++) {
            $candidate = $this->tokenGenerator->generateUuidV4();
            if ($repo->findOneBy(['pingUuid' => $candidate]) === null) {
                return $candidate;
            }
        }

        throw new RuntimeException('Konnte keine eindeutige Geräte-UUIDv4 erzeugen.');
    }

    private function generateUniquePingToken(?string $mustDifferFrom = null): string
    {
        $repo = $this->entityManager->getRepository(Device::class);

        for ($attempt = 0; $attempt < self::MAX_TOKEN_GENERATION_ATTEMPTS; $attempt++) {
            $candidate = $this->tokenGenerator->generateBase64UrlToken(16); // 128 Bit CSPRNG (22 Zeichen)
            if ($mustDifferFrom !== null && hash_equals($mustDifferFrom, $candidate)) {
                continue;
            }

            if ($repo->findOneBy(['pingToken' => $candidate]) === null) {
                return $candidate;
            }
        }

        throw new RuntimeException('Konnte keinen eindeutigen Geräte-Ping-Token erzeugen.');
    }

    private function findOrFail(int $deviceId): Device
    {
        $device = $this->entityManager->find(Device::class, $deviceId);
        if (!$device instanceof Device) {
            throw new DeviceNotFoundException();
        }

        return $device;
    }

    private function denyDeviceAccess(
        User $actor,
        string $action,
        string $reason,
        string $targetId,
        ?string $ipAddress,
    ): never {
        $this->auditLogger->log(
            eventType: 'security.authz_denied',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'device',
            targetId: $targetId,
            details: [
                'action' => $action,
                'reason' => $reason,
                'role' => $actor->getRole()->value,
            ],
        );

        throw new AuthorizationException('Zugriff verweigert.');
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
