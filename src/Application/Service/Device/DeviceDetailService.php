<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Heartbeat\HeartbeatAdapterDisabledException;
use App\Application\Service\Heartbeat\HeartbeatIngestionResult;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Heartbeat\HeartbeatPayloadTooLargeException;
use App\Application\Service\Heartbeat\HeartbeatRateLimitException;
use App\Application\Service\Heartbeat\HeartbeatValidationException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Schedule\CronGermanTranslator;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\Device;
use App\Domain\Entity\DeviceMetric;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\Ping;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\ScheduleType;
use App\View\SvgMetricChart;
use App\View\SvgMetricChartBuilder;
use App\View\SvgMetricChartPoint;
use App\View\SvgMetricChartThreshold;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Throwable;

/**
 * Aggregations- und Aktions-Service für die Geräte-Detailseite (`/devices/{id}`, T6.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.1 / V1.3.4: Serverseitige, strikt XML-kodierte SVG-Verlaufsdiagramme ohne Script/Inline-Styles
 * - V8.2.2: IDOR-Prüfung über `DeviceService::getForUser()` & `MetricRuleService::listForDevice()`
 * - V8.2.3: Strenger BOPLA-Schutz (`ping_uuid`, `ping_token`, Standort-`ping_key`, Endpunkt-URLs,
 *   Filter-Regeln und Client-IPs werden für `Viewer` niemals geladen oder zurückgegeben)
 */
final readonly class DeviceDetailService
{
    public const string RANGE_24H = '24h';
    public const string RANGE_7D = '7d';
    public const string RANGE_30D = '30d';

    /** @var array<string, string> */
    private const array RANGE_MODIFIERS = [
        self::RANGE_24H => '-24 hours',
        self::RANGE_7D => '-7 days',
        self::RANGE_30D => '-30 days',
    ];

    private const int MAX_PING_HISTORY_ITEMS = 50;
    private const int MAX_METRIC_ROWS_QUERY = 2500;
    private const int MAX_CHARTS = 8;
    private const int MAX_BODY_EXCERPT_DISPLAY = 240;

    /** @var list<HeartbeatAdapterType> */
    private const array TEST_PING_ADAPTER_PRIORITY = [
        HeartbeatAdapterType::CustomApi,
        HeartbeatAdapterType::Healthchecks,
        HeartbeatAdapterType::UptimeKuma,
        HeartbeatAdapterType::Webhook,
        HeartbeatAdapterType::Email,
    ];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private DeviceService $deviceService,
        private LocationService $locationService,
        private MetricRuleService $metricRuleService,
        private HeartbeatAdapterRegistry $adapterRegistry,
        private HeartbeatIngestionService $ingestionService,
        private CronGermanTranslator $cronTranslator,
        private SvgMetricChartBuilder $chartBuilder,
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private BootstrapConfig $config,
    ) {
    }

    public function getDeviceDetail(
        User $actor,
        int $deviceId,
        string $range = self::RANGE_24H,
        string $ipAddress = '127.0.0.1',
        ?DateTimeImmutable $now = null,
    ): DeviceDetailData {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $selectedRange = $this->normalizeRange($range);

        // IDOR-Prüfung (Viewer bei fremdem/unbekanntem Gerät -> AuthorizationException 403)
        $device = $this->deviceService->getForUser($actor, $deviceId, $ipAddress);
        $location = $device->getLocation();
        $locationId = $location->getId() ?? 0;

        $isLocationPaused = $this->locationService->isEffectivelyPaused($location, $utcNow);
        $isEffectivelyPaused = $this->deviceService->isEffectivelyPaused($device, $utcNow);
        $rawStatus = $device->getStatus();
        $effectiveStatus = $isEffectivelyPaused ? DeviceStatus::Paused : $rawStatus;

        $metricRules = $this->metricRuleService->listForDevice($actor, $deviceId, $ipAddress);
        $currentMetrics = $this->extractCurrentMetrics($device->getLastMetricsJson());
        $timezone = $this->resolveDisplayTimezone();
        $metricCharts = $this->buildMetricCharts($device, $selectedRange, $metricRules, $utcNow, $timezone);
        $pingHistory = $this->loadPingHistory($device, $actor->isAdmin());

        // ASVS V8.2.3: Endpunkt-Tokens, URLs & Filter-Regeln strikt nur für Admins
        $pingUuid = null;
        $pingToken = null;
        $endpointGuides = [];
        $disabledAdapterLabels = [];
        $filterRulesSummary = [];

        if ($actor->isAdmin()) {
            $pingUuid = $device->getPingUuid();
            $pingToken = $device->getPingToken();
            $endpoints = $this->buildEndpointGuides($device);
            $endpointGuides = $endpoints['enabled'];
            $disabledAdapterLabels = $endpoints['disabled'];
            $filterRulesSummary = $this->summarizeFilterRules($device->getFilterRulesJson());
        }

        return new DeviceDetailData(
            appName: $this->resolveAppName(),
            deviceId: $device->getId() ?? $deviceId,
            locationId: $locationId,
            locationName: $location->getName(),
            name: $device->getName(),
            placement: $device->getPlacement(),
            slug: $device->getSlug(),
            description: $device->getDescription(),
            rawStatus: $rawStatus,
            effectiveStatus: $effectiveStatus,
            isPaused: $device->isPaused(),
            isLocationPaused: $isLocationPaused,
            isEffectivelyPaused: $isEffectivelyPaused,
            pausedUntil: $device->getPausedUntil(),
            locationPausedUntil: $location->getPausedUntil(),
            scheduleType: $device->getScheduleType(),
            scheduleSummary: $this->formatScheduleSummary($device),
            cronExpression: $device->getCronExpression(),
            cronTimezone: $device->getCronTimezone(),
            graceSeconds: $device->getGraceSeconds(),
            graceSummary: $this->formatDurationGerman($device->getGraceSeconds()),
            lastPingAt: $device->getLastPingAt(),
            nextDueAt: $device->getNextDueAt(),
            selectedRange: $selectedRange,
            currentMetrics: $currentMetrics,
            metricCharts: $metricCharts,
            pingHistory: $pingHistory,
            metricRules: $metricRules,
            maxMetricRules: MetricRuleService::MAX_RULES_PER_DEVICE,
            pingUuid: $pingUuid,
            pingToken: $pingToken,
            endpointGuides: $endpointGuides,
            disabledAdapterLabels: $disabledAdapterLabels,
            filterRulesSummary: $filterRulesSummary,
        );
    }

    /**
     * Löst einen manuellen Admin-Test-Ping über die reguläre Ingestion-Pipeline aus (T6.3).
     *
     * @throws DeviceNotFoundException
     * @throws DeviceValidationException
     */
    public function triggerTestPing(
        User $actor,
        int $deviceId,
        string $ipAddress = '127.0.0.1',
        ?DateTimeImmutable $now = null,
    ): HeartbeatIngestionResult {
        $this->authorizationService->assertAdmin($actor, 'device.test_ping', $ipAddress);
        $device = $this->deviceService->getForUser($actor, $deviceId, $ipAddress);

        $adapterType = null;
        foreach (self::TEST_PING_ADAPTER_PRIORITY as $candidate) {
            if ($this->adapterRegistry->isSettingEnabled($candidate)) {
                $adapterType = $candidate;
                break;
            }
        }

        if (!$adapterType instanceof HeartbeatAdapterType) {
            throw new DeviceValidationException([
                'Es ist derzeit kein Heartbeat-Endpunkt aktiviert. Bitte aktiviere zuerst mindestens einen Endpunkt in den Einstellungen.',
            ]);
        }

        $payload = new HeartbeatPayload(
            adapter: $adapterType,
            signal: PingSignalType::Success,
            remoteIp: $ipAddress,
            userAgent: 'Heartbeat-Monitoring Admin-Test',
            httpMethod: 'POST',
            rawBody: sprintf('OK – Manueller Test-Ping durch Administrator (%s).', $actor->getUsername()),
            rejectOversizedBody: false,
            receivedAt: $now,
        );

        try {
            return $this->ingestionService->ingest($device, $payload);
        } catch (HeartbeatAdapterDisabledException) {
            throw new DeviceValidationException(['Der gewählte Heartbeat-Endpunkt ist deaktiviert.']);
        } catch (HeartbeatRateLimitException $exception) {
            throw new DeviceValidationException([
                sprintf('Zu viele Test-Pings in kurzer Zeit. Bitte warte %d Sekunden.', $exception->getRetryAfterSeconds()),
            ]);
        } catch (HeartbeatPayloadTooLargeException|HeartbeatValidationException $exception) {
            throw new DeviceValidationException([$exception->getMessage()]);
        }
    }

    /**
     * @param list<MetricRule> $metricRules
     *
     * @return list<SvgMetricChart>
     */
    private function buildMetricCharts(
        Device $device,
        string $rangeKey,
        array $metricRules,
        DateTimeImmutable $utcNow,
        string $timezone,
    ): array {
        $modifier = self::RANGE_MODIFIERS[$rangeKey] ?? self::RANGE_MODIFIERS[self::RANGE_24H];
        $since = $utcNow->modify($modifier);

        /** @var list<DeviceMetric> $rows */
        $rows = $this->entityManager->createQueryBuilder()
            ->select('m')
            ->from(DeviceMetric::class, 'm')
            ->where('m.device = :device')
            ->andWhere('m.valueNumeric IS NOT NULL')
            ->andWhere('m.recordedAt >= :since')
            ->setParameter('device', $device)
            ->setParameter('since', $since)
            ->orderBy('m.recordedAt', 'DESC')
            ->addOrderBy('m.id', 'DESC')
            ->setMaxResults(self::MAX_METRIC_ROWS_QUERY)
            ->getQuery()
            ->getResult();

        if ($rows === []) {
            return [];
        }

        /** @var array<string, array{unit: ?string, points: list<SvgMetricChartPoint>}> $seriesByKey */
        $seriesByKey = [];
        foreach ($rows as $row) {
            $numVal = $row->getValueNumeric();
            if ($numVal === null || !is_finite($numVal)) {
                continue;
            }
            $key = $row->getMetricKey();
            if (!isset($seriesByKey[$key])) {
                if (count($seriesByKey) >= self::MAX_CHARTS) {
                    continue;
                }
                $seriesByKey[$key] = [
                    'unit' => $row->getUnit(),
                    'points' => [],
                ];
            } elseif ($seriesByKey[$key]['unit'] === null && $row->getUnit() !== null) {
                $seriesByKey[$key]['unit'] = $row->getUnit();
            }

            $seriesByKey[$key]['points'][] = new SvgMetricChartPoint($row->getRecordedAt(), $numVal);
        }

        ksort($seriesByKey, SORT_NATURAL | SORT_FLAG_CASE);

        // Aktive numerische Schwellwertregeln je Metrik-Schlüssel für optionale Referenzlinien aufbereiten
        /** @var array<string, list<SvgMetricChartThreshold>> $thresholdsByKey */
        $thresholdsByKey = [];
        foreach ($metricRules as $rule) {
            if (!$rule->isEnabled()) {
                continue;
            }
            if (!in_array($rule->getOperator(), [
                MetricOperator::GreaterThan,
                MetricOperator::GreaterThanOrEqual,
                MetricOperator::LessThan,
                MetricOperator::LessThanOrEqual,
                MetricOperator::Equal,
            ], true)) {
                continue;
            }
            $rawThreshold = trim($rule->getThresholdValue());
            if (!is_numeric($rawThreshold)) {
                continue;
            }
            $val = (float) $rawThreshold;
            if (!is_finite($val)) {
                continue;
            }

            $label = sprintf(
                'Schwellwert %s %s (%s)',
                $rule->getOperator()->value,
                $rawThreshold,
                strtoupper($rule->getSeverity()->value),
            );
            $thresholdsByKey[$rule->getMetricKey()][] = new SvgMetricChartThreshold(
                value: $val,
                severity: $rule->getSeverity()->value,
                label: $label,
            );
        }

        $charts = [];
        foreach ($seriesByKey as $metricKey => $series) {
            $chart = $this->chartBuilder->build(
                metricKey: $metricKey,
                unit: $series['unit'],
                rangeKey: $rangeKey,
                points: $series['points'],
                thresholds: $thresholdsByKey[$metricKey] ?? [],
                timezone: $timezone,
            );
            if ($chart instanceof SvgMetricChart) {
                $charts[] = $chart;
            }
        }

        return $charts;
    }

    /**
     * @return list<DevicePingHistoryItem>
     */
    private function loadPingHistory(Device $device, bool $includeAdminFields): array
    {
        /** @var list<Ping> $pings */
        $pings = $this->entityManager->createQueryBuilder()
            ->select('p')
            ->from(Ping::class, 'p')
            ->where('p.device = :device')
            ->setParameter('device', $device)
            ->orderBy('p.receivedAt', 'DESC')
            ->addOrderBy('p.id', 'DESC')
            ->setMaxResults(self::MAX_PING_HISTORY_ITEMS)
            ->getQuery()
            ->getResult();

        $items = [];
        foreach ($pings as $ping) {
            $signal = $ping->getSignalType();
            $rawExcerpt = $ping->getBodyExcerpt();
            $excerpt = null;
            if ($rawExcerpt !== null && trim($rawExcerpt) !== '') {
                $cleanExcerpt = preg_replace('/\s+/u', ' ', trim($rawExcerpt)) ?? trim($rawExcerpt);
                if (mb_strlen($cleanExcerpt, 'UTF-8') > self::MAX_BODY_EXCERPT_DISPLAY) {
                    $excerpt = mb_substr($cleanExcerpt, 0, self::MAX_BODY_EXCERPT_DISPLAY, 'UTF-8') . ' …';
                } else {
                    $excerpt = $cleanExcerpt;
                }
            }

            $items[] = new DevicePingHistoryItem(
                id: $ping->getId() ?? 0,
                adapter: $ping->getAdapter(),
                adapterLabel: $this->formatAdapterLabel($ping->getAdapter()),
                signalType: $signal,
                signalLabel: $this->formatSignalLabel($signal),
                signalBadgeClass: $this->resolveSignalBadgeClass($signal),
                exitCode: $ping->getExitCode(),
                durationMs: $ping->getDurationMs(),
                runId: $ping->getRunId(),
                bodyExcerpt: $excerpt,
                metricCount: $this->countMetricsInJson($ping->getMetricsJson()),
                remoteIp: $includeAdminFields ? $ping->getRemoteIp() : null,
                receivedAt: $ping->getReceivedAt(),
            );
        }

        return $items;
    }

    /**
     * @return list<DeviceMetricCard>
     */
    private function extractCurrentMetrics(?string $rawJson): array
    {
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

        $cards = [];
        foreach ($decoded as $key => $entry) {
            if (!is_string($key) || trim($key) === '') {
                continue;
            }

            $displayValue = null;
            $unit = null;
            $isNumeric = false;
            $recordedAt = null;

            if (is_array($entry)) {
                if (isset($entry['value_numeric']) && (is_int($entry['value_numeric']) || is_float($entry['value_numeric']) || is_numeric($entry['value_numeric']))) {
                    $displayValue = $this->formatNumeric((float) $entry['value_numeric']);
                    $isNumeric = true;
                } elseif (isset($entry['value_text']) && is_string($entry['value_text']) && trim($entry['value_text']) !== '') {
                    $displayValue = mb_substr(trim($entry['value_text']), 0, 80, 'UTF-8');
                } elseif (isset($entry['value']) && is_scalar($entry['value'])) {
                    if (is_bool($entry['value'])) {
                        $displayValue = $entry['value'] ? 'Ja' : 'Nein';
                    } elseif (is_numeric($entry['value'])) {
                        $displayValue = $this->formatNumeric((float) $entry['value']);
                        $isNumeric = true;
                    } else {
                        $displayValue = mb_substr(trim($entry['value']), 0, 80, 'UTF-8');
                    }
                }

                if (isset($entry['unit']) && is_string($entry['unit']) && trim($entry['unit']) !== '') {
                    $unit = mb_substr(trim($entry['unit']), 0, 32, 'UTF-8');
                }

                if (isset($entry['recorded_at']) && is_string($entry['recorded_at']) && trim($entry['recorded_at']) !== '') {
                    try {
                        $recordedAt = new DateTimeImmutable($entry['recorded_at'], new DateTimeZone('UTC'));
                    } catch (Throwable) {
                        $recordedAt = null;
                    }
                }
            } elseif (is_scalar($entry)) {
                if (is_bool($entry)) {
                    $displayValue = $entry ? 'Ja' : 'Nein';
                } elseif (is_numeric($entry)) {
                    $displayValue = $this->formatNumeric((float) $entry);
                    $isNumeric = true;
                } else {
                    $displayValue = mb_substr(trim($entry), 0, 80, 'UTF-8');
                }
            }

            if ($displayValue === null || $displayValue === '') {
                continue;
            }

            $cards[] = new DeviceMetricCard(
                key: mb_substr(trim($key), 0, 64, 'UTF-8'),
                displayValue: $displayValue,
                unit: $unit,
                isNumeric: $isNumeric,
                recordedAt: $recordedAt,
            );
        }

        usort($cards, static fn (DeviceMetricCard $a, DeviceMetricCard $b): int => strcasecmp($a->key, $b->key));

        return $cards;
    }

    /**
     * Erzeugt die Admin-exklusiven Endpunkt-URLs & kopierbaren Beispiel-Befehle je aktiviertem Adapter.
     *
     * @return array{enabled: list<DeviceEndpointGuide>, disabled: list<string>}
     */
    private function buildEndpointGuides(Device $device): array
    {
        $scheme = $this->config->requireHttps ? 'https' : 'http';
        $host = $this->config->singleHostMode ? $this->config->uiHost : $this->config->pingHost;
        $baseUrl = sprintf('%s://%s', $scheme, $host);

        $pingUuid = $device->getPingUuid();
        $pingToken = $device->getPingToken();
        $locationPingKey = $device->getLocation()->getPingKey();
        $slug = $device->getSlug();

        $enabled = [];
        $disabled = [];

        // 1. Healthchecks.io
        if ($this->adapterRegistry->isSettingEnabled(HeartbeatAdapterType::Healthchecks)) {
            $uuidUrl = sprintf('%s/ping/%s', $baseUrl, $pingUuid);
            $slugUrl = sprintf('%s/ping/%s/%s', $baseUrl, $locationPingKey, $slug);
            $enabled[] = new DeviceEndpointGuide(
                adapterKey: HeartbeatAdapterType::Healthchecks->value,
                label: 'Healthchecks.io',
                primaryLabel: 'UUID-Ping-URL',
                primaryValue: $uuidUrl,
                secondaryLabel: 'Standort-Slug-URL',
                secondaryValue: $slugUrl,
                exampleLabel: 'Beispiel (curl)',
                exampleCommand: sprintf('curl -fsS -m 10 --retry 3 "%s"', $uuidUrl),
                hint: 'Unterstützt zusätzlich /start, /fail, /log, /{exit_code} (0..255) sowie ?rid=<run_id> zur Laufzeitmessung.',
            );
        } else {
            $disabled[] = 'Healthchecks.io';
        }

        // 2. Uptime Kuma Push
        if ($this->adapterRegistry->isSettingEnabled(HeartbeatAdapterType::UptimeKuma)) {
            $pushUrl = sprintf('%s/api/push/%s?status=up&msg=OK&ping=', $baseUrl, $pingToken);
            $enabled[] = new DeviceEndpointGuide(
                adapterKey: HeartbeatAdapterType::UptimeKuma->value,
                label: 'Uptime Kuma Push',
                primaryLabel: 'Push-URL',
                primaryValue: $pushUrl,
                secondaryLabel: null,
                secondaryValue: null,
                exampleLabel: 'Beispiel (curl)',
                exampleCommand: sprintf('curl -fsS -m 10 "%s/api/push/%s?status=up&msg=OK&ping=42"', $baseUrl, $pingToken),
                hint: 'Speichert den optionalen Parameter ping automatisch als numerische Metrik ping_ms.',
            );
        } else {
            $disabled[] = 'Uptime Kuma Push';
        }

        // 3. Eigener Custom-JSON-Metrik-Endpunkt
        if ($this->adapterRegistry->isSettingEnabled(HeartbeatAdapterType::CustomApi)) {
            $apiUrl = sprintf('%s/api/v1/heartbeat', $baseUrl);
            $enabled[] = new DeviceEndpointGuide(
                adapterKey: HeartbeatAdapterType::CustomApi->value,
                label: 'Custom JSON Metric API',
                primaryLabel: 'Endpunkt-URL (POST + Bearer-Token)',
                primaryValue: $apiUrl,
                secondaryLabel: 'Bearer-Token',
                secondaryValue: $pingToken,
                exampleLabel: 'Beispiel (curl mit Metriken)',
                exampleCommand: sprintf(
                    'curl -fsS -m 10 -X POST "%s" -H "Authorization: Bearer %s" -H "Content-Type: application/json" -d \'{"status":"up","metrics":{"disk_percent":{"value":42.5,"unit":"%%"}}}\'',
                    $apiUrl,
                    $pingToken,
                ),
                hint: 'Empfohlen für Server-Skripte, NAS & Home Assistant: überträgt das Token geschützt im Authorization-Header statt in der URL.',
            );
        } else {
            $disabled[] = 'Custom JSON Metric API';
        }

        // 4. Generischer Webhook
        if ($this->adapterRegistry->isSettingEnabled(HeartbeatAdapterType::Webhook)) {
            $webhookUrl = sprintf('%s/webhook/%s', $baseUrl, $pingToken);
            $enabled[] = new DeviceEndpointGuide(
                adapterKey: HeartbeatAdapterType::Webhook->value,
                label: 'Generischer Webhook',
                primaryLabel: 'Webhook-URL',
                primaryValue: $webhookUrl,
                secondaryLabel: null,
                secondaryValue: null,
                exampleLabel: 'Beispiel (curl POST)',
                exampleCommand: sprintf(
                    'curl -fsS -m 10 -X POST "%s" -H "Content-Type: application/json" -d \'{"status":"ok","message":"Backup abgeschlossen"}\'',
                    $webhookUrl,
                ),
                hint: 'Akzeptiert application/json, application/x-www-form-urlencoded und text/plain und wertet konfigurierte Keyword-Filter aus.',
            );
        } else {
            $disabled[] = 'Generischer Webhook';
        }

        // 5. E-Mail-Heartbeat via IMAP
        if ($this->adapterRegistry->isSettingEnabled(HeartbeatAdapterType::Email)) {
            $imapAddress = $this->buildEmailHeartbeatAddress($pingToken);
            $enabled[] = new DeviceEndpointGuide(
                adapterKey: HeartbeatAdapterType::Email->value,
                label: 'E-Mail-Heartbeat (IMAP)',
                primaryLabel: 'Zieladresse (Plus-Adressierung)',
                primaryValue: $imapAddress,
                secondaryLabel: 'Alternativ Betreff-Token',
                secondaryValue: sprintf('[hb:%s]', $pingToken),
                exampleLabel: 'Betreff-Beispiel',
                exampleCommand: sprintf('Backup-Bericht %s [hb:%s]', $device->getName(), $pingToken),
                hint: 'Abruf erfolgt automatisch im Cron-Intervall über das konfigurierte TLS-IMAP-Postfach.',
            );
        } else {
            $disabled[] = 'E-Mail-Heartbeat (IMAP)';
        }

        return [
            'enabled' => $enabled,
            'disabled' => $disabled,
        ];
    }

    private function buildEmailHeartbeatAddress(string $pingToken): string
    {
        $configuredUser = trim($this->settingsService->get(SettingsService::KEY_IMAP_USERNAME) ?? '');
        if ($configuredUser !== '' && str_contains($configuredUser, '@')) {
            [$local, $domain] = explode('@', $configuredUser, 2);
            $local = trim($local);
            $domain = trim($domain);
            if ($local !== '' && $domain !== '') {
                return sprintf('%s+hb+%s@%s', $local, $pingToken, $domain);
            }
        }

        return sprintf('hb+%s@%s', $pingToken, $this->config->pingHost);
    }

    /**
     * @return list<string>
     */
    private function summarizeFilterRules(?string $rawJson): array
    {
        if ($rawJson === null || trim($rawJson) === '') {
            return [];
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($rawJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $summary = [];
        if (($decoded['only_post'] ?? false) === true) {
            $summary[] = 'Nur HTTP-POST erlaubt (GET/HEAD werden abgelehnt)';
        }

        $listLabels = [
            'subject_keywords_fail' => 'Betreff-Keywords (Fail)',
            'subject_keywords_success' => 'Betreff-Keywords (Success)',
            'subject_keywords_start' => 'Betreff-Keywords (Start)',
            'body_keywords_fail' => 'Body-Keywords (Fail)',
            'body_keywords_success' => 'Body-Keywords (Success)',
            'body_keywords_start' => 'Body-Keywords (Start)',
            'allowed_senders' => 'Erlaubte E-Mail-Absender',
        ];

        foreach ($listLabels as $key => $label) {
            if (!isset($decoded[$key]) || !is_array($decoded[$key]) || $decoded[$key] === []) {
                continue;
            }
            $values = array_values(array_filter(
                $decoded[$key],
                static fn (mixed $v): bool => is_string($v) && trim($v) !== '',
            ));
            if ($values !== []) {
                $summary[] = sprintf('%s: %s', $label, implode(', ', $values));
            }
        }

        return $summary;
    }

    private function formatScheduleSummary(Device $device): string
    {
        if ($device->getScheduleType() === ScheduleType::Cron) {
            $expr = $device->getCronExpression() ?? '';
            if ($expr !== '') {
                try {
                    return $this->cronTranslator->translate($expr);
                } catch (Throwable) {
                    return 'Cron: ' . $expr;
                }
            }

            return 'Cron-Zeitplan';
        }

        $seconds = $device->getIntervalSeconds() ?? 3600;

        return 'Alle ' . $this->formatDurationGerman($seconds);
    }

    private function formatDurationGerman(int $seconds): string
    {
        if ($seconds <= 0) {
            return '0 Sekunden';
        }

        if ($seconds % 604800 === 0) {
            $weeks = intdiv($seconds, 604800);

            return $weeks === 1 ? '1 Woche' : $weeks . ' Wochen';
        }

        if ($seconds % 86400 === 0) {
            $days = intdiv($seconds, 86400);

            return $days === 1 ? '1 Tag' : $days . ' Tage';
        }

        if ($seconds % 3600 === 0) {
            $hours = intdiv($seconds, 3600);

            return $hours === 1 ? '1 Stunde' : $hours . ' Stunden';
        }

        if ($seconds % 60 === 0) {
            $minutes = intdiv($seconds, 60);

            return $minutes === 1 ? '1 Minute' : $minutes . ' Minuten';
        }

        return $seconds === 1 ? '1 Sekunde' : $seconds . ' Sekunden';
    }

    private function formatAdapterLabel(HeartbeatAdapterType $adapter): string
    {
        return match ($adapter) {
            HeartbeatAdapterType::Healthchecks => 'Healthchecks',
            HeartbeatAdapterType::UptimeKuma => 'Uptime Kuma',
            HeartbeatAdapterType::CustomApi => 'Custom API',
            HeartbeatAdapterType::Webhook => 'Webhook',
            HeartbeatAdapterType::Email => 'E-Mail',
        };
    }

    private function formatSignalLabel(PingSignalType $signal): string
    {
        return match ($signal) {
            PingSignalType::Success => 'Erfolg',
            PingSignalType::Fail => 'Fehler',
            PingSignalType::Start => 'Start',
            PingSignalType::Log => 'Log',
            PingSignalType::Ignored => 'Ignoriert',
        };
    }

    private function resolveSignalBadgeClass(PingSignalType $signal): string
    {
        return match ($signal) {
            PingSignalType::Success => 'badge--up',
            PingSignalType::Fail => 'badge--down',
            PingSignalType::Start => 'badge--started',
            PingSignalType::Log => 'badge--neutral',
            PingSignalType::Ignored => 'badge--paused',
        };
    }

    private function countMetricsInJson(?string $rawJson): int
    {
        if ($rawJson === null || trim($rawJson) === '') {
            return 0;
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($rawJson, true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return 0;
        }

        return is_array($decoded) ? count($decoded) : 0;
    }

    private function formatNumeric(float $value): string
    {
        if (abs($value - round($value)) < 0.00001) {
            return number_format($value, 0, ',', '.');
        }

        return rtrim(rtrim(number_format($value, 2, ',', '.'), '0'), ',');
    }

    private function normalizeRange(string $raw): string
    {
        $lower = strtolower(trim($raw));

        return isset(self::RANGE_MODIFIERS[$lower]) ? $lower : self::RANGE_24H;
    }

    private function resolveDisplayTimezone(): string
    {
        $configured = trim($this->settingsService->get(SettingsService::KEY_APP_TIMEZONE) ?? '');

        return $configured !== '' ? $configured : 'Europe/Vienna';
    }

    private function resolveAppName(): string
    {
        $configured = trim($this->settingsService->get(SettingsService::KEY_APP_NAME) ?? '');

        return $configured !== '' ? $configured : 'Heartbeat Monitoring';
    }
}
