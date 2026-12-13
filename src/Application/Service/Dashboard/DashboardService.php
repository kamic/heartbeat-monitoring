<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricDisplayConfigService;
use App\Application\Service\SettingsService;
use App\Application\Service\System\ComponentUpdateCheckService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\Device;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Throwable;

/**
 * Aggregations-Service für das Übersichts-Dashboard (`/`) und die Standort-Detailseite (`/locations/{id}`, T6.2).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V8.2.2: Strikter IDOR-/Objekt-Schutz über `LocationService` und `DeviceService`
 * - V8.2.3: Feld-Level-BOPLA-Schutz (`ping_key`, `ping_uuid`, `ping_token` strikt für Viewer ausgeblendet)
 * - V13.4.5: Admin-exklusives Update-Banner (wird für Viewer niemals geladen oder ausgegeben)
 */
final readonly class DashboardService
{
    public const string FILTER_ALL = 'all';
    public const string FILTER_ISSUES = 'issues';

    /** @var list<string> */
    public const array ALLOWED_STATUS_FILTERS = [
        self::FILTER_ALL,
        self::FILTER_ISSUES,
        'down',
        'warning',
        'up',
        'started',
        'paused',
        'new',
    ];

    public function __construct(
        private LocationService $locationService,
        private DeviceService $deviceService,
        private CronLockService $cronLockService,
        private ComponentUpdateCheckService $updateCheckService,
        private SettingsService $settingsService,
        private BootstrapConfig $config,
        private EntityManagerInterface $entityManager,
        private MetricDisplayConfigService $metricDisplayConfigService,
    ) {
    }

    public function getOverview(
        User $actor,
        string $searchQuery = '',
        string $statusFilter = self::FILTER_ALL,
        string $ipAddress = '127.0.0.1',
        ?DateTimeImmutable $now = null,
    ): DashboardOverviewData {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $cleanQuery = $this->normalizeSearchQuery($searchQuery);
        $cleanStatus = $this->normalizeStatusFilter($statusFilter);

        $locations = $this->locationService->listForUser($actor);
        $devices = $this->deviceService->listForUser($actor, null, $ipAddress);
        $ruleSeveritiesByDevice = $this->loadActiveRuleSeveritiesByDevice($devices);

        /** @var array<int, list<Device>> $devicesByLocation */
        $devicesByLocation = [];
        foreach ($devices as $device) {
            $locId = $device->getLocation()->getId();
            if ($locId === null) {
                continue;
            }
            $devicesByLocation[$locId][] = $device;
        }

        $kpis = [
            'locations' => count($locations),
            'devices' => 0,
            'up' => 0,
            'started' => 0,
            'warning' => 0,
            'down' => 0,
            'paused' => 0,
            'new' => 0,
        ];

        $cards = [];

        foreach ($locations as $location) {
            $locationId = $location->getId();
            if ($locationId === null) {
                continue;
            }

            $locationPaused = $this->locationService->isEffectivelyPaused($location, $utcNow);
            $locationDevices = $devicesByLocation[$locationId] ?? [];

            $counts = $this->emptyCounts();
            $allSummaries = [];
            foreach ($locationDevices as $device) {
                $summary = $this->buildDeviceSummary(
                    $device,
                    $utcNow,
                    $ruleSeveritiesByDevice[$device->getId() ?? 0] ?? [],
                );
                $allSummaries[] = $summary;
                $this->incrementCounts($counts, $summary->effectiveStatus);
                $this->incrementKpiDeviceCounts($kpis, $summary->effectiveStatus);
            }

            usort($allSummaries, [$this, 'compareDeviceSummaries']);

            $locationNameMatches = $cleanQuery !== '' && $this->containsCaseInsensitive($location->getName(), $cleanQuery);

            $filteredSummaries = [];
            foreach ($allSummaries as $summary) {
                $matchesStatus = $this->matchesStatusFilter($summary->effectiveStatus, $cleanStatus);
                if (!$matchesStatus) {
                    continue;
                }

                if ($cleanQuery === '' || $locationNameMatches || $this->deviceMatchesQuery($summary, $cleanQuery)) {
                    $filteredSummaries[] = $summary;
                }
            }

            $overallStatus = $this->resolveLocationOverallStatus($locationPaused, $counts);

            // Filter-Logik für Standortkarte:
            // - Ohne Filter werden alle zugänglichen Standorte angezeigt (auch leere Standorte).
            // - Mit Suchbegriff/Statusfilter werden nur passende Standorte (oder passende Geräte darin) gezeigt.
            $includeCard = true;
            if ($cleanQuery !== '' || $cleanStatus !== self::FILTER_ALL) {
                $locationMatchesStatusOnly = $cleanStatus === self::FILTER_ALL
                    || ($cleanStatus === 'paused' && $locationPaused)
                    || $this->matchesStatusFilter($overallStatus, $cleanStatus);

                $includeCard = $filteredSummaries !== []
                    || ($locationNameMatches && $locationMatchesStatusOnly);
            }

            if (!$includeCard) {
                continue;
            }

            $cards[] = new DashboardLocationCard(
                id: $locationId,
                name: $location->getName(),
                isPaused: $location->isPaused(),
                isEffectivelyPaused: $locationPaused,
                pausedUntil: $location->getPausedUntil(),
                overallStatus: $overallStatus,
                counts: $counts,
                devices: $filteredSummaries,
            );
        }

        usort($cards, [$this, 'compareLocationCards']);

        $cronStatus = $this->cronLockService->getStatus(CronLockService::LOCK_MAIN, $utcNow);
        $cronHealthState = $cronStatus->isHealthy
            ? 'healthy'
            : ($cronStatus->lastRunAt === null ? 'never' : 'stale');

        // ASVS V13.4.5: Update-Banner ausschließlich für Admins abrufen!
        $updateBanner = null;
        if ($actor->isAdmin()) {
            $updateBanner = $this->updateCheckService->getAdminBannerSummary($actor, $ipAddress, $utcNow);
        }

        return new DashboardOverviewData(
            appName: $this->resolveAppName(),
            kpis: $kpis,
            cronStatus: $cronStatus,
            cronHealthState: $cronHealthState,
            updateBanner: $updateBanner,
            locations: $cards,
            filterQuery: $cleanQuery,
            filterStatus: $cleanStatus,
            totalLocationCount: count($locations),
            totalDeviceCount: $kpis['devices'],
        );
    }

    public function getLocationDetail(
        User $actor,
        int $locationId,
        string $searchQuery = '',
        string $statusFilter = self::FILTER_ALL,
        string $ipAddress = '127.0.0.1',
        ?DateTimeImmutable $now = null,
    ): LocationDetailData {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $cleanQuery = $this->normalizeSearchQuery($searchQuery);
        $cleanStatus = $this->normalizeStatusFilter($statusFilter);

        // IDOR-Prüfung (wirft AuthorizationException für Viewer bei fremdem/unbekanntem Standort, LocationNotFoundException für Admin)
        $location = $this->locationService->getForUser($actor, $locationId, $ipAddress);
        $devices = $this->deviceService->listForUser($actor, $locationId, $ipAddress);
        $ruleSeveritiesByDevice = $this->loadActiveRuleSeveritiesByDevice($devices);

        $counts = $this->emptyCounts();
        $filteredSummaries = [];

        foreach ($devices as $device) {
            $summary = $this->buildDeviceSummary(
                $device,
                $utcNow,
                $ruleSeveritiesByDevice[$device->getId() ?? 0] ?? [],
            );
            $this->incrementCounts($counts, $summary->effectiveStatus);

            if (!$this->matchesStatusFilter($summary->effectiveStatus, $cleanStatus)) {
                continue;
            }

            if ($cleanQuery !== '' && !$this->deviceMatchesQuery($summary, $cleanQuery)) {
                continue;
            }

            $filteredSummaries[] = $summary;
        }

        usort($filteredSummaries, [$this, 'compareDeviceSummaries']);

        $isEffectivelyPaused = $this->locationService->isEffectivelyPaused($location, $utcNow);

        // ASVS V8.2.3 / V13.4.5: Standort-Ping-Key strikt nur für Admin!
        $pingKey = null;
        $pingBaseUrl = null;
        if ($actor->isAdmin()) {
            $pingKey = $location->getPingKey();
            $scheme = $this->config->requireHttps ? 'https' : 'http';
            $host = $this->config->singleHostMode ? $this->config->uiHost : $this->config->pingHost;
            $pingBaseUrl = sprintf('%s://%s/ping/%s', $scheme, $host, $pingKey);
        }

        return new LocationDetailData(
            appName: $this->resolveAppName(),
            location: $location,
            isEffectivelyPaused: $isEffectivelyPaused,
            pausedUntil: $location->getPausedUntil(),
            pingKey: $pingKey,
            pingExampleBaseUrl: $pingBaseUrl,
            counts: $counts,
            devices: $filteredSummaries,
            filterQuery: $cleanQuery,
            filterStatus: $cleanStatus,
            totalDeviceCount: $counts['total'],
        );
    }

    /**
     * @param array<string, string> $ruleSeveritiesByKey
     */
    private function buildDeviceSummary(
        Device $device,
        DateTimeImmutable $utcNow,
        array $ruleSeveritiesByKey = [],
    ): DashboardDeviceSummary {
        $effectivelyPaused = $this->deviceService->isEffectivelyPaused($device, $utcNow);
        $rawStatus = $device->getStatus();
        $effectiveStatus = $effectivelyPaused ? DeviceStatus::Paused : $rawStatus;

        return new DashboardDeviceSummary(
            id: $device->getId() ?? 0,
            locationId: $device->getLocation()->getId() ?? 0,
            name: $device->getName(),
            placement: $device->getPlacement(),
            slug: $device->getSlug(),
            rawStatus: $rawStatus,
            effectiveStatus: $effectiveStatus,
            isPaused: $device->isPaused(),
            isEffectivelyPaused: $effectivelyPaused,
            pausedUntil: $device->getPausedUntil(),
            lastPingAt: $device->getLastPingAt(),
            nextDueAt: $device->getNextDueAt(),
            metricPreviews: $this->extractMetricPreviews(
                $device->getLastMetricsJson(),
                $device->getMetricDisplayConfigJson(),
                $ruleSeveritiesByKey,
            ),
        );
    }

    /**
     * Lädt aktive Metrik-Schwellwertregeln für alle übergebenen Geräte in einer einzigen Query (kein N+1).
     *
     * @param list<Device> $devices
     *
     * @return array<int, array<string, string>>
     */
    private function loadActiveRuleSeveritiesByDevice(array $devices): array
    {
        if ($devices === []) {
            return [];
        }

        /** @var list<MetricRule> $rules */
        $rules = $this->entityManager->createQueryBuilder()
            ->select('r')
            ->from(MetricRule::class, 'r')
            ->where('r.device IN (:devices)')
            ->andWhere('r.isEnabled = true')
            ->setParameter('devices', $devices)
            ->getQuery()
            ->getResult();

        /** @var array<int, list<MetricRule>> $rulesByDevice */
        $rulesByDevice = [];
        foreach ($rules as $rule) {
            $deviceId = $rule->getDevice()->getId();
            if ($deviceId === null) {
                continue;
            }
            $rulesByDevice[$deviceId][] = $rule;
        }

        $result = [];
        foreach ($rulesByDevice as $deviceId => $deviceRules) {
            $result[$deviceId] = $this->metricDisplayConfigService->buildRuleSeverityMap($deviceRules);
        }

        return $result;
    }

    /**
     * Decodiert bis zu 4 priorisierte bzw. konfigurierte Metrik-Vorschau-Einträge aus `devices.last_metrics_json` (E-013).
     *
     * @param array<string, string> $ruleSeveritiesByKey
     *
     * @return list<DashboardMetricPreview>
     */
    private function extractMetricPreviews(
        ?string $rawJson,
        ?string $displayConfigJson,
        array $ruleSeveritiesByKey = [],
    ): array {
        if ($rawJson === null || trim($rawJson) === '') {
            return [];
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($rawJson, true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        /** @var array<string, DashboardMetricPreview> $byKey */
        $byKey = [];
        /** @var array<string, bool> $numericKeys */
        $numericKeys = [];

        foreach ($decoded as $key => $entry) {
            if (!is_string($key) || trim($key) === '') {
                continue;
            }
            $cleanKey = trim($key);

            $displayValue = null;
            $unit = null;
            $isNumeric = false;

            if (is_array($entry)) {
                if (isset($entry['value_numeric']) && (is_int($entry['value_numeric']) || is_float($entry['value_numeric']) || is_numeric($entry['value_numeric']))) {
                    $displayValue = $this->formatNumericMetric((float) $entry['value_numeric']);
                    $isNumeric = true;
                } elseif (isset($entry['value_text']) && is_string($entry['value_text']) && trim($entry['value_text']) !== '') {
                    $displayValue = mb_substr(trim($entry['value_text']), 0, 32, 'UTF-8');
                } elseif (isset($entry['value']) && is_scalar($entry['value'])) {
                    if (is_bool($entry['value'])) {
                        $displayValue = $entry['value'] ? 'Ja' : 'Nein';
                    } elseif (is_numeric($entry['value'])) {
                        $displayValue = $this->formatNumericMetric((float) $entry['value']);
                        $isNumeric = true;
                    } else {
                        $displayValue = mb_substr(trim($entry['value']), 0, 32, 'UTF-8');
                    }
                }

                if (isset($entry['unit']) && is_string($entry['unit']) && trim($entry['unit']) !== '') {
                    $unit = mb_substr(trim($entry['unit']), 0, 16, 'UTF-8');
                }
            } elseif (is_scalar($entry)) {
                if (is_bool($entry)) {
                    $displayValue = $entry ? 'Ja' : 'Nein';
                } elseif (is_numeric($entry)) {
                    $displayValue = $this->formatNumericMetric((float) $entry);
                    $isNumeric = true;
                } else {
                    $displayValue = mb_substr(trim($entry), 0, 32, 'UTF-8');
                }
            }

            if ($displayValue === null || $displayValue === '') {
                continue;
            }

            $byKey[$cleanKey] = new DashboardMetricPreview(
                key: mb_substr($cleanKey, 0, 40, 'UTF-8'),
                displayValue: $displayValue,
                unit: $unit,
            );
            if ($isNumeric) {
                $numericKeys[$cleanKey] = true;
            }
        }

        if ($byKey === []) {
            return [];
        }

        $displayConfig = $this->metricDisplayConfigService->parse($displayConfigJson);
        $selectedKeys = $this->metricDisplayConfigService->selectPreviewKeys(
            availableKeys: array_keys($byKey),
            config: $displayConfig,
            ruleSeveritiesByKey: $ruleSeveritiesByKey,
            numericKeys: $numericKeys,
        );

        $previews = [];
        foreach ($selectedKeys as $selectedKey) {
            if (isset($byKey[$selectedKey])) {
                $previews[] = $byKey[$selectedKey];
            }
        }

        return $previews;
    }

    private function formatNumericMetric(float $value): string
    {
        if (abs($value - round($value)) < 0.00001) {
            return number_format($value, 0, ',', '.');
        }

        return rtrim(rtrim(number_format($value, 2, ',', '.'), '0'), ',');
    }

    /**
     * @return array{total: int, up: int, started: int, warning: int, down: int, paused: int, new: int}
     */
    private function emptyCounts(): array
    {
        return [
            'total' => 0,
            'up' => 0,
            'started' => 0,
            'warning' => 0,
            'down' => 0,
            'paused' => 0,
            'new' => 0,
        ];
    }

    /**
     * @param array{total: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $counts
     */
    private function incrementCounts(array &$counts, DeviceStatus $status): void
    {
        $counts['total']++;
        $counts[$status->value]++;
    }

    /**
     * @param array{locations: int, devices: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $kpis
     */
    private function incrementKpiDeviceCounts(array &$kpis, DeviceStatus $status): void
    {
        $kpis['devices']++;
        $kpis[$status->value]++;
    }

    /**
     * @param array{total: int, up: int, started: int, warning: int, down: int, paused: int, new: int} $counts
     */
    private function resolveLocationOverallStatus(bool $locationPaused, array $counts): DeviceStatus
    {
        if ($locationPaused) {
            return DeviceStatus::Paused;
        }
        if ($counts['down'] > 0) {
            return DeviceStatus::Down;
        }
        if ($counts['warning'] > 0) {
            return DeviceStatus::Warning;
        }
        if ($counts['started'] > 0) {
            return DeviceStatus::Started;
        }
        if ($counts['up'] > 0) {
            return DeviceStatus::Up;
        }
        if ($counts['paused'] > 0 && $counts['paused'] === $counts['total']) {
            return DeviceStatus::Paused;
        }

        return DeviceStatus::New;
    }

    private function matchesStatusFilter(DeviceStatus $status, string $filter): bool
    {
        return match ($filter) {
            self::FILTER_ALL => true,
            self::FILTER_ISSUES => $status === DeviceStatus::Down || $status === DeviceStatus::Warning,
            default => $status->value === $filter,
        };
    }

    private function deviceMatchesQuery(DashboardDeviceSummary $device, string $query): bool
    {
        if ($this->containsCaseInsensitive($device->name, $query)) {
            return true;
        }
        if ($device->placement !== null && $this->containsCaseInsensitive($device->placement, $query)) {
            return true;
        }

        return $this->containsCaseInsensitive($device->slug, $query);
    }

    private function containsCaseInsensitive(string $haystack, string $needle): bool
    {
        return mb_stripos($haystack, $needle, 0, 'UTF-8') !== false;
    }

    private function normalizeSearchQuery(string $raw): string
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', trim($raw));

        return mb_substr($cleaned ?? '', 0, 100, 'UTF-8');
    }

    private function normalizeStatusFilter(string $raw): string
    {
        $lower = strtolower(trim($raw));

        return in_array($lower, self::ALLOWED_STATUS_FILTERS, true) ? $lower : self::FILTER_ALL;
    }

    private function compareDeviceSummaries(DashboardDeviceSummary $a, DashboardDeviceSummary $b): int
    {
        $weightDiff = $this->statusSortWeight($a->effectiveStatus) <=> $this->statusSortWeight($b->effectiveStatus);
        if ($weightDiff !== 0) {
            return $weightDiff;
        }

        return strcasecmp($a->name, $b->name);
    }

    private function compareLocationCards(DashboardLocationCard $a, DashboardLocationCard $b): int
    {
        $weightDiff = $this->statusSortWeight($a->overallStatus) <=> $this->statusSortWeight($b->overallStatus);
        if ($weightDiff !== 0) {
            return $weightDiff;
        }

        return strcasecmp($a->name, $b->name);
    }

    private function statusSortWeight(DeviceStatus $status): int
    {
        return match ($status) {
            DeviceStatus::Down => 0,
            DeviceStatus::Warning => 1,
            DeviceStatus::Started => 2,
            DeviceStatus::Up => 3,
            DeviceStatus::New => 4,
            DeviceStatus::Paused => 5,
        };
    }

    private function resolveAppName(): string
    {
        $configured = trim($this->settingsService->get(SettingsService::KEY_APP_NAME) ?? '');

        return $configured !== '' ? $configured : 'Heartbeat Monitoring';
    }
}
