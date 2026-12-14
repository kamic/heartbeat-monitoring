<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Device\DeviceDetailService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceNotFoundException;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Device\DeviceValidationException;
use App\Application\Service\Filter\PingFilterRules;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\Schedule\ScheduleValidationException;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\SimpleIntervalUnit;
use App\Http\Middleware\SessionMiddleware;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Exception\HttpNotFoundException;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für überwachte Geräte (`devices`, T3.3 + Detail-UI T6.3).
 *
 * - Lese-Endpunkte (`/devices`, `/devices/{id}`): IDOR- & BOPLA-geschützt (`ping_uuid`, `ping_token`
 *   und `filter_rules_json` werden für `Viewer` niemals ausgeliefert, ASVS V8.2.2 / V8.2.3).
 *   Liefert für Browser-Anfragen auf `/devices/{id}` die HTML-Detailseite (Twig Auto-Escaping `V1.2.1`)
 *   und für `Accept: application/json` weiterhin das gewohnte JSON-Format.
 * - Schreib-Endpunkte: Strikt `Admin`-exklusiv mit expliziter Eingabe-Whitelist (ASVS V15.3.3).
 */
final readonly class DeviceController
{
    /** @var list<string> */
    private const array ALLOWED_WRITE_FIELDS = [
        'location_id',
        'name',
        'placement',
        'slug',
        'description',
        'schedule_type',
        'interval_seconds',
        'interval_value',
        'interval_unit',
        'cron_expression',
        'cron_timezone',
        'grace_seconds',
        'grace_value',
        'grace_unit',
        'filter_rules',
        'filter_only_post',
        'filter_subject_keywords_fail',
        'filter_subject_keywords_success',
        'filter_subject_keywords_start',
        'filter_body_keywords_fail',
        'filter_body_keywords_success',
        'filter_body_keywords_start',
        'filter_allowed_senders',
    ];

    /** @var array<string, int> */
    private const array GRACE_UNIT_MULTIPLIERS = [
        'seconds' => 1,
        'minutes' => 60,
        'hours' => 3600,
        'days' => 86400,
    ];

    /** @var list<string> */
    private const array COMMON_TIMEZONES = [
        'Europe/Vienna',
        'Europe/Berlin',
        'Europe/Zurich',
        'UTC',
        'Europe/London',
        'America/New_York',
    ];

    /** @var array<string, string> */
    private const array PAUSE_PRESET_MODIFIERS = [
        '1h' => '+1 hour',
        '4h' => '+4 hours',
        '24h' => '+24 hours',
        '7d' => '+7 days',
    ];

    public function __construct(
        private DeviceService $deviceService,
        private DeviceDetailService $deviceDetailService,
        private LocationService $locationService,
        private ScheduleService $scheduleService,
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
    }

    public function showCreateForm(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        $locations = $this->locationService->listForUser($actor);
        $query = $request->getQueryParams();
        $requestedLocationId = is_string($query['location_id'] ?? null) ? $this->parseId(trim($query['location_id'])) : null;

        $selectedLocationId = '';
        if ($requestedLocationId !== null) {
            foreach ($locations as $loc) {
                if ($loc->getId() === $requestedLocationId) {
                    $selectedLocationId = (string) $requestedLocationId;
                    break;
                }
            }
        }
        if ($selectedLocationId === '' && $locations !== []) {
            $firstId = $locations[0]->getId();
            if ($firstId !== null) {
                $selectedLocationId = (string) $firstId;
            }
        }

        $form = $this->defaultFormState($selectedLocationId);

        return $this->renderDeviceForm($request, $response, $actor, $locations, null, $form, [], 200);
    }

    /**
     * @param array<string, string> $args
     */
    public function showEditForm(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            throw new HttpNotFoundException($request);
        }

        try {
            $device = $this->deviceService->getForUser($actor, $deviceId, $this->getRemoteIp($request));
        } catch (DeviceNotFoundException) {
            throw new HttpNotFoundException($request);
        }

        $locations = $this->locationService->listForUser($actor);
        $form = $this->formStateFromDevice($device);

        return $this->renderDeviceForm($request, $response, $actor, $locations, $device, $form, [], 200);
    }

    public function listDevices(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        if (!$this->wantsJson($request)) {
            return $response->withStatus(302)->withHeader('Location', '/');
        }

        $query = $request->getQueryParams();
        $locationId = null;
        if (isset($query['location_id']) && is_string($query['location_id']) && trim($query['location_id']) !== '') {
            $locationId = $this->parseId(trim($query['location_id']));
            if ($locationId === null) {
                return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
            }
        }

        $ip = $this->getRemoteIp($request);
        $devices = $this->deviceService->listForUser($actor, $locationId, $ip);
        $projected = array_map(
            fn (Device $device): array => $this->projectDevice($actor, $device, $ip),
            $devices,
        );

        return $this->json($response, 200, ['devices' => $projected]);
    }

    /**
     * @param array<string, string> $args
     */
    public function getDevice(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $ip = $this->getRemoteIp($request);

        if ($this->wantsJson($request)) {
            try {
                $device = $this->deviceService->getForUser($actor, $deviceId, $ip);
            } catch (DeviceNotFoundException $exception) {
                return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
            }

            return $this->json($response, 200, ['device' => $this->projectDevice($actor, $device, $ip)]);
        }

        $query = $request->getQueryParams();
        $range = is_string($query['range'] ?? null) ? $query['range'] : DeviceDetailService::RANGE_24H;

        try {
            $detail = $this->deviceDetailService->getDeviceDetail($actor, $deviceId, $range, $ip);
        } catch (DeviceNotFoundException) {
            throw new HttpNotFoundException($request);
        }

        return $this->html($response, 200, 'devices/detail.html.twig', [
            'app_name' => $detail->appName,
            'current_user' => $actor,
            'current_path' => '/devices/' . $deviceId,
            'csrf_token' => $this->getCsrfToken($request),
            'detail' => $detail,
            'flash_messages' => $this->resolveFlashFromQuery($request),
            'action_errors' => [],
            'rule_errors' => [],
            'rule_form' => [
                'metric_key' => '',
                'operator' => '>',
                'threshold_value' => '',
                'severity' => 'warning',
                'description' => '',
            ],
            'rule_edit_id' => null,
            'rule_edit_form' => null,
        ]);
    }

    /**
     * Metriken-Detailseite (`/devices/{id}/metrics`, E-013):
     * Aktuelle Metrik-Tabelle, Admin-Konfigurationsmatrix, alle Grafiken & paginierte Verlaufstabelle.
     *
     * @param array<string, string> $args
     */
    public function getDeviceMetrics(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $query = $request->getQueryParams();
        $range = is_string($query['range'] ?? null) ? $query['range'] : DeviceDetailService::RANGE_24H;
        $selectedMetric = is_string($query['metric'] ?? null) ? trim($query['metric']) : null;
        if ($selectedMetric === '') {
            $selectedMetric = null;
        }
        $page = $this->parseIntField($query['page'] ?? null) ?? 1;
        $ip = $this->getRemoteIp($request);

        try {
            $metrics = $this->deviceDetailService->getDeviceMetricsDetail(
                actor: $actor,
                deviceId: $deviceId,
                range: $range,
                selectedMetric: $selectedMetric,
                page: $page,
                ipAddress: $ip,
            );
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'device_id' => $metrics->deviceId,
                'range' => $metrics->selectedRange,
                'selected_metric' => $metrics->selectedMetric,
                'display_config' => [
                    'preview_keys' => $metrics->displayConfig->previewKeys,
                    'chart_keys' => $metrics->displayConfig->chartKeys,
                    'is_default' => $metrics->displayConfig->isDefault(),
                ],
                'charts_count' => count($metrics->metricCharts),
                'history_total' => $metrics->historyTotal,
                'history_page' => $metrics->historyPage,
                'history_total_pages' => $metrics->historyTotalPages,
            ]);
        }

        return $this->html($response, 200, 'devices/metrics.html.twig', [
            'app_name' => $metrics->appName,
            'current_user' => $actor,
            'current_path' => '/devices/' . $deviceId . '/metrics',
            'csrf_token' => $this->getCsrfToken($request),
            'metrics' => $metrics,
            'flash_messages' => $this->resolveFlashFromQuery($request),
            'config_errors' => [],
        ]);
    }

    /**
     * Speichert die gerätespezifische Metrik-Anzeige-Konfiguration (`POST /devices/{id}/metrics/display`, Admin-only, E-013).
     *
     * @param array<string, string> $args
     */
    public function updateMetricDisplayConfig(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $input = $this->extractAllowed($request, ['preview_keys', 'chart_keys', 'reset_default', 'range', 'metric']);
        $rawPreview = is_array($input['preview_keys'] ?? null) ? array_values($input['preview_keys']) : [];
        $rawCharts = is_array($input['chart_keys'] ?? null) ? array_values($input['chart_keys']) : [];
        $resetDefault = isset($input['reset_default']) && in_array((string) $input['reset_default'], ['1', 'true', 'yes', 'on'], true);
        $range = is_string($input['range'] ?? null) && $input['range'] !== '' ? $input['range'] : DeviceDetailService::RANGE_24H;
        $selectedMetric = is_string($input['metric'] ?? null) && trim($input['metric']) !== '' ? trim($input['metric']) : null;
        $ip = $this->getRemoteIp($request);

        try {
            $savedConfig = $this->deviceDetailService->updateMetricDisplayConfig(
                actor: $actor,
                deviceId: $deviceId,
                rawPreviewKeys: $rawPreview,
                rawChartKeys: $rawCharts,
                resetToDefault: $resetDefault,
                ipAddress: $ip,
            );
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (DeviceValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Metrik-Konfiguration ungültig.',
                    'errors' => $exception->getErrors(),
                    'status' => 422,
                ]);
            }

            $metrics = $this->deviceDetailService->getDeviceMetricsDetail(
                actor: $actor,
                deviceId: $deviceId,
                range: $range,
                selectedMetric: $selectedMetric,
                page: 1,
                ipAddress: $ip,
            );

            return $this->html($response, 422, 'devices/metrics.html.twig', [
                'app_name' => $metrics->appName,
                'current_user' => $actor,
                'current_path' => '/devices/' . $deviceId . '/metrics',
                'csrf_token' => $this->getCsrfToken($request),
                'metrics' => $metrics,
                'flash_messages' => [],
                'config_errors' => $exception->getErrors(),
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => $resetDefault ? 'reset' : 'saved',
                'display_config' => [
                    'preview_keys' => $savedConfig->previewKeys,
                    'chart_keys' => $savedConfig->chartKeys,
                    'is_default' => $savedConfig->isDefault(),
                ],
            ]);
        }

        $params = [
            'range' => $range,
            'notice' => $resetDefault ? 'metrics_reset' : 'metrics_saved',
        ];
        if ($selectedMetric !== null) {
            $params['metric'] = $selectedMetric;
        }

        return $response
            ->withStatus(302)
            ->withHeader('Location', '/devices/' . $deviceId . '/metrics?' . http_build_query($params));
    }

    public function suggestSlug(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['location_id', 'name', 'exclude_device_id']);
        $locationId = $this->parseIntField($input['location_id'] ?? null);
        $name = is_string($input['name'] ?? null) ? $input['name'] : '';
        $excludeDeviceId = $this->parseIntField($input['exclude_device_id'] ?? null);

        if ($locationId === null || $locationId < 1) {
            return $this->json($response, 422, [
                'error' => 'Slug-Vorschlag fehlgeschlagen.',
                'errors' => ['Bitte eine gültige Standort-ID angeben.'],
            ]);
        }

        try {
            $suggestion = $this->deviceService->suggestSlug(
                $actor,
                $locationId,
                $name,
                $excludeDeviceId,
                $this->getRemoteIp($request),
            );
        } catch (DeviceValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Slug-Vorschlag fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, $suggestion);
    }

    public function createDevice(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $dto = $this->buildDeviceInput($request);
            $device = $this->deviceService->create($actor, $dto, $ip);
        } catch (DeviceValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Gerät konnte nicht angelegt werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $locations = $this->locationService->listForUser($actor);
            $form = $this->formStateFromRequest($request, null);

            return $this->renderDeviceForm($request, $response, $actor, $locations, null, $form, $exception->getErrors(), 422);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 201, ['device' => $this->projectDevice($actor, $device, $ip)]);
        }

        $createdId = $device->getId();

        return $response
            ->withStatus(303)
            ->withHeader('Location', $createdId !== null ? '/devices/' . $createdId . '?notice=created' : '/');
    }

    /**
     * @param array<string, string> $args
     */
    public function updateDevice(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $dto = $this->buildDeviceInput($request);
            $device = $this->deviceService->update($actor, $deviceId, $dto, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (DeviceValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Gerät konnte nicht aktualisiert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            try {
                $existingDevice = $this->deviceService->getForUser($actor, $deviceId, $ip);
            } catch (DeviceNotFoundException) {
                throw new HttpNotFoundException($request);
            }

            $locations = $this->locationService->listForUser($actor);
            $form = $this->formStateFromRequest($request, $existingDevice);

            return $this->renderDeviceForm($request, $response, $actor, $locations, $existingDevice, $form, $exception->getErrors(), 422);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['device' => $this->projectDevice($actor, $device, $ip)]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=updated');
    }

    /**
     * @param array<string, string> $args
     */
    public function rotatePingToken(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $device = $this->deviceService->rotatePingToken($actor, $deviceId, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'ping_token_rotated',
                'device' => $this->projectDevice($actor, $device, $ip),
            ]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=token_rotated');
    }

    /**
     * @param array<string, string> $args
     */
    public function sendTestPing(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $result = $this->deviceDetailService->triggerTestPing($actor, $deviceId, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (DeviceValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Test-Ping konnte nicht ausgeführt werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $detail = $this->deviceDetailService->getDeviceDetail($actor, $deviceId, DeviceDetailService::RANGE_24H, $ip);

            return $this->html($response, 422, 'devices/detail.html.twig', [
                'app_name' => $detail->appName,
                'current_user' => $actor,
                'current_path' => '/devices/' . $deviceId,
                'csrf_token' => $this->getCsrfToken($request),
                'detail' => $detail,
                'flash_messages' => [],
                'action_errors' => $exception->getErrors(),
                'rule_errors' => [],
                'rule_form' => [
                    'metric_key' => '',
                    'operator' => '>',
                    'threshold_value' => '',
                    'severity' => 'warning',
                    'description' => '',
                ],
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'test_ping_sent',
                'ping_id' => $result->ping->getId(),
                'device_status' => $result->newStatus->value,
            ]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=test_ping_sent');
    }

    /**
     * @param array<string, string> $args
     */
    public function setPause(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['is_paused', 'paused_until', 'pause_preset']);
        $paused = $this->toBool($input['is_paused'] ?? false);

        $pausedUntil = null;
        $rawPreset = is_string($input['pause_preset'] ?? null) ? strtolower(trim($input['pause_preset'])) : '';
        $rawPausedUntil = $input['paused_until'] ?? null;

        if ($paused) {
            if ($rawPreset !== '' && isset(self::PAUSE_PRESET_MODIFIERS[$rawPreset])) {
                $pausedUntil = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
                    ->modify(self::PAUSE_PRESET_MODIFIERS[$rawPreset]);
            } elseif (is_string($rawPausedUntil) && trim($rawPausedUntil) !== '') {
                $parsed = $this->parseDateTime(trim($rawPausedUntil));
                if ($parsed === null) {
                    $errors = ['Ungültiges Datums-/Zeitformat für paused_until (ISO-8601 erwartet).'];
                    if ($this->wantsJson($request)) {
                        return $this->json($response, 422, [
                            'error' => 'Geräte-Pause konnte nicht gespeichert werden.',
                            'errors' => $errors,
                        ]);
                    }

                    $detail = $this->deviceDetailService->getDeviceDetail($actor, $deviceId, DeviceDetailService::RANGE_24H, $this->getRemoteIp($request));

                    return $this->html($response, 422, 'devices/detail.html.twig', [
                        'app_name' => $detail->appName,
                        'current_user' => $actor,
                        'current_path' => '/devices/' . $deviceId,
                        'csrf_token' => $this->getCsrfToken($request),
                        'detail' => $detail,
                        'flash_messages' => [],
                        'action_errors' => $errors,
                        'rule_errors' => [],
                        'rule_form' => [
                            'metric_key' => '',
                            'operator' => '>',
                            'threshold_value' => '',
                            'severity' => 'warning',
                            'description' => '',
                        ],
                    ]);
                }
                $pausedUntil = $parsed;
            }
        }

        $ip = $this->getRemoteIp($request);

        try {
            $device = $this->deviceService->setPause($actor, $deviceId, $paused, $pausedUntil, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (DeviceValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Geräte-Pause konnte nicht gespeichert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $detail = $this->deviceDetailService->getDeviceDetail($actor, $deviceId, DeviceDetailService::RANGE_24H, $ip);

            return $this->html($response, 422, 'devices/detail.html.twig', [
                'app_name' => $detail->appName,
                'current_user' => $actor,
                'current_path' => '/devices/' . $deviceId,
                'csrf_token' => $this->getCsrfToken($request),
                'detail' => $detail,
                'flash_messages' => [],
                'action_errors' => $exception->getErrors(),
                'rule_errors' => [],
                'rule_form' => [
                    'metric_key' => '',
                    'operator' => '>',
                    'threshold_value' => '',
                    'severity' => 'warning',
                    'description' => '',
                ],
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => $device->isPaused() ? 'paused' : 'resumed',
                'device' => $this->projectDevice($actor, $device, $ip),
            ]);
        }

        $notice = $device->isPaused() ? 'paused' : 'resumed';

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=' . $notice);
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteDevice(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);
        $locationId = null;

        try {
            $device = $this->deviceService->getForUser($actor, $deviceId, $ip);
            $locationId = $device->getLocation()->getId();
            $this->deviceService->delete($actor, $deviceId, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deleted', 'device_id' => $deviceId]);
        }

        $redirect = $locationId !== null ? '/locations/' . $locationId : '/';

        return $response
            ->withStatus(303)
            ->withHeader('Location', $redirect);
    }

    /**
     * @return list<array{type: string, message: string}>
     */
    private function resolveFlashFromQuery(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        $notice = is_string($query['notice'] ?? null) ? trim($query['notice']) : '';

        return match ($notice) {
            'created' => [['type' => 'success', 'message' => 'Gerät wurde erfolgreich angelegt.']],
            'updated' => [['type' => 'success', 'message' => 'Gerät wurde erfolgreich aktualisiert.']],
            'paused' => [['type' => 'warning', 'message' => 'Geräte-Wartungsmodus (Pause) wurde aktiviert.']],
            'resumed' => [['type' => 'success', 'message' => 'Geräte-Überwachung wurde wieder fortgesetzt.']],
            'token_rotated' => [['type' => 'success', 'message' => 'Der Geräte-Ping-Token wurde neu erzeugt. Der bisherige Token ist sofort ungültig.']],
            'test_ping_sent' => [['type' => 'success', 'message' => 'Test-Ping wurde erfolgreich empfangen und in der Historie protokolliert.']],
            'rule_created' => [['type' => 'success', 'message' => 'Metrik-Schwellwertregel wurde angelegt.']],
            'rule_updated' => [['type' => 'success', 'message' => 'Metrik-Schwellwertregel wurde aktualisiert.']],
            'rule_toggled' => [['type' => 'info', 'message' => 'Status der Metrik-Schwellwertregel wurde umgeschaltet.']],
            'rule_deleted' => [['type' => 'info', 'message' => 'Metrik-Schwellwertregel wurde gelöscht.']],
            'metrics_saved' => [['type' => 'success', 'message' => 'Metrik-Anzeige für Vorschau und Übersicht wurde gespeichert.']],
            'metrics_reset' => [['type' => 'info', 'message' => 'Metrik-Anzeige wurde auf den automatischen Smart-Default zurückgesetzt.']],
            default => [],
        };
    }

    private function buildDeviceInput(ServerRequestInterface $request): DeviceInput
    {
        $input = $this->extractAllowed($request, self::ALLOWED_WRITE_FIELDS);

        $locationId = $this->parseIntField($input['location_id'] ?? null) ?? 0;
        $name = is_string($input['name'] ?? null) ? $input['name'] : '';
        $placement = is_string($input['placement'] ?? null) ? $input['placement'] : null;
        $slug = is_string($input['slug'] ?? null) ? $input['slug'] : null;
        $description = is_string($input['description'] ?? null) ? $input['description'] : null;

        $rawScheduleType = is_string($input['schedule_type'] ?? null) ? strtolower(trim($input['schedule_type'])) : 'simple';
        $scheduleType = ScheduleType::tryFrom($rawScheduleType);
        if (!$scheduleType instanceof ScheduleType) {
            throw new DeviceValidationException(['Ungültiger Zeitplan-Typ (erlaubt: simple oder cron).']);
        }

        $intervalSeconds = $this->parseIntField($input['interval_seconds'] ?? null);
        if ($scheduleType === ScheduleType::Simple && $intervalSeconds === null && (array_key_exists('interval_value', $input) || array_key_exists('interval_unit', $input))) {
            $intervalValue = $this->parseIntField($input['interval_value'] ?? null);
            $rawUnit = is_string($input['interval_unit'] ?? null) ? strtolower(trim($input['interval_unit'])) : '';
            $unit = SimpleIntervalUnit::tryFrom($rawUnit);

            if ($intervalValue === null || $intervalValue < 1) {
                throw new DeviceValidationException(['Der Intervallwert muss eine positive Ganzzahl (mindestens 1) sein.']);
            }
            if (!$unit instanceof SimpleIntervalUnit) {
                throw new DeviceValidationException(['Ungültige Zeiteinheit für das Intervall angegeben.']);
            }

            $maxForUnit = intdiv(ScheduleService::MAX_INTERVAL_SECONDS, $unit->secondsPerUnit());
            if ($intervalValue > $maxForUnit) {
                throw new DeviceValidationException(['Das angegebene Intervall überschreitet das Maximum von 365 Tagen.']);
            }

            try {
                $intervalSeconds = $this->scheduleService->intervalToSeconds($intervalValue, $unit);
            } catch (ScheduleValidationException $exception) {
                throw new DeviceValidationException($exception->getErrors());
            }
        }

        $cronExpression = is_string($input['cron_expression'] ?? null) ? $input['cron_expression'] : null;
        $cronTimezone = is_string($input['cron_timezone'] ?? null) && trim($input['cron_timezone']) !== ''
            ? $input['cron_timezone']
            : ScheduleService::DEFAULT_TIMEZONE;

        $graceSeconds = $this->parseIntField($input['grace_seconds'] ?? null);
        if ($graceSeconds === null && (array_key_exists('grace_value', $input) || array_key_exists('grace_unit', $input))) {
            $graceValue = $this->parseIntField($input['grace_value'] ?? null);
            $rawGraceUnit = is_string($input['grace_unit'] ?? null) ? strtolower(trim($input['grace_unit'])) : 'minutes';
            $multiplier = self::GRACE_UNIT_MULTIPLIERS[$rawGraceUnit] ?? null;

            if ($graceValue === null || $graceValue < 0) {
                throw new DeviceValidationException(['Die Karenzzeit (Grace Time) muss eine nicht-negative Ganzzahl sein.']);
            }
            if ($multiplier === null) {
                throw new DeviceValidationException(['Ungültige Zeiteinheit für die Karenzzeit angegeben.']);
            }

            $maxGraceForUnit = intdiv(ScheduleService::MAX_GRACE_SECONDS, $multiplier);
            if ($graceValue > $maxGraceForUnit) {
                throw new DeviceValidationException(['Die Karenzzeit darf maximal 30 Tage (2.592.000 Sekunden) betragen.']);
            }

            $graceSeconds = $graceValue * $multiplier;
        }
        if ($graceSeconds === null) {
            $graceSeconds = 300;
        }

        $filterRules = null;
        if (array_key_exists('filter_rules', $input) && $input['filter_rules'] !== null && $input['filter_rules'] !== '') {
            if (is_array($input['filter_rules'])) {
                /** @var array<string, mixed> $rulesArr */
                $rulesArr = $input['filter_rules'];
                $filterRules = $rulesArr;
            } elseif (is_string($input['filter_rules'])) {
                /** @var mixed $decoded */
                $decoded = json_decode($input['filter_rules'], true);
                if (!is_array($decoded)) {
                    throw new DeviceValidationException(['filter_rules muss ein gültiges JSON-Objekt sein.']);
                }
                /** @var array<string, mixed> $decodedArr */
                $decodedArr = $decoded;
                $filterRules = $decodedArr;
            } else {
                throw new DeviceValidationException(['filter_rules besitzt ein ungültiges Format.']);
            }
        } elseif ($this->hasStructuredFilterInput($input)) {
            $filterRules = $this->buildStructuredFilterRules($input);
        }

        return new DeviceInput(
            locationId: $locationId,
            name: $name,
            placement: $placement,
            slug: $slug,
            description: $description,
            scheduleType: $scheduleType,
            intervalSeconds: $intervalSeconds,
            cronExpression: $cronExpression,
            cronTimezone: $cronTimezone,
            graceSeconds: $graceSeconds,
            filterRules: $filterRules,
        );
    }

    /**
     * Rendert das Geräte-Anlege-/Bearbeitungsformular (T6.4) inkl. Cron-Cheatsheet & Live-Vorschau.
     *
     * @param list<Location> $locations
     * @param array<string, mixed> $form
     * @param list<string> $errors
     */
    private function renderDeviceForm(
        ServerRequestInterface $request,
        ResponseInterface $response,
        User $actor,
        array $locations,
        ?Device $device,
        array $form,
        array $errors,
        int $statusCode,
    ): ResponseInterface {
        $isEdit = $device instanceof Device;
        $deviceId = $isEdit ? $device->getId() : null;
        $cronExpr = is_string($form['cron_expression'] ?? null) ? $form['cron_expression'] : '';
        $cronTz = is_string($form['cron_timezone'] ?? null) ? $form['cron_timezone'] : ScheduleService::DEFAULT_TIMEZONE;

        return $this->html($response, $statusCode, 'devices/form.html.twig', [
            'app_name' => $this->resolveAppName(),
            'current_user' => $actor,
            'current_path' => $deviceId !== null ? '/devices/' . $deviceId : '/locations',
            'csrf_token' => $this->getCsrfToken($request),
            'is_edit' => $isEdit,
            'device' => $device,
            'form_action' => $deviceId !== null ? '/devices/' . $deviceId : '/devices',
            'locations' => $locations,
            'form' => $form,
            'form_errors' => $errors,
            'common_timezones' => self::COMMON_TIMEZONES,
            'all_timezones' => DateTimeZone::listIdentifiers(),
            'cron_cheatsheet' => $this->scheduleService->getCronCheatsheet(),
            'initial_cron_preview' => $this->buildInitialCronPreview($cronExpr, $cronTz),
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function defaultFormState(string $selectedLocationId): array
    {
        return [
            'location_id' => $selectedLocationId,
            'name' => '',
            'placement' => '',
            'slug' => '',
            'description' => '',
            'schedule_type' => ScheduleType::Simple->value,
            'interval_value' => '1',
            'interval_unit' => SimpleIntervalUnit::Hours->value,
            'cron_expression' => '0 3 * * *',
            'cron_timezone' => ScheduleService::DEFAULT_TIMEZONE,
            'grace_value' => '5',
            'grace_unit' => 'minutes',
            'filter_only_post' => false,
            'filter_subject_keywords_fail' => '',
            'filter_subject_keywords_success' => '',
            'filter_subject_keywords_start' => '',
            'filter_body_keywords_fail' => '',
            'filter_body_keywords_success' => '',
            'filter_body_keywords_start' => '',
            'filter_allowed_senders' => '',
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function formStateFromDevice(Device $device): array
    {
        $intervalSeconds = $device->getIntervalSeconds() ?? 3600;
        [$intervalValue, $intervalUnit] = $this->splitIntervalSeconds($intervalSeconds);
        [$graceValue, $graceUnit] = $this->splitGraceSeconds($device->getGraceSeconds());
        $rules = PingFilterRules::fromJson($device->getFilterRulesJson());
        $locationId = $device->getLocation()->getId();

        return [
            'location_id' => $locationId !== null ? (string) $locationId : '',
            'name' => $device->getName(),
            'placement' => $device->getPlacement() ?? '',
            'slug' => $device->getSlug(),
            'description' => $device->getDescription() ?? '',
            'schedule_type' => $device->getScheduleType()->value,
            'interval_value' => (string) $intervalValue,
            'interval_unit' => $intervalUnit->value,
            'cron_expression' => $device->getCronExpression() ?? '0 3 * * *',
            'cron_timezone' => $device->getCronTimezone(),
            'grace_value' => (string) $graceValue,
            'grace_unit' => $graceUnit,
            'filter_only_post' => $rules->onlyPost,
            'filter_subject_keywords_fail' => implode("\n", $rules->subjectKeywordsFail),
            'filter_subject_keywords_success' => implode("\n", $rules->subjectKeywordsSuccess),
            'filter_subject_keywords_start' => implode("\n", $rules->subjectKeywordsStart),
            'filter_body_keywords_fail' => implode("\n", $rules->bodyKeywordsFail),
            'filter_body_keywords_success' => implode("\n", $rules->bodyKeywordsSuccess),
            'filter_body_keywords_start' => implode("\n", $rules->bodyKeywordsStart),
            'filter_allowed_senders' => implode("\n", $rules->allowedSenders),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function formStateFromRequest(ServerRequestInterface $request, ?Device $fallbackDevice): array
    {
        $base = $fallbackDevice instanceof Device
            ? $this->formStateFromDevice($fallbackDevice)
            : $this->defaultFormState('');

        $input = $this->extractAllowed($request, self::ALLOWED_WRITE_FIELDS);

        $scheduleType = is_string($input['schedule_type'] ?? null) ? strtolower(trim($input['schedule_type'])) : (string) $base['schedule_type'];
        if (!in_array($scheduleType, [ScheduleType::Simple->value, ScheduleType::Cron->value], true)) {
            $scheduleType = ScheduleType::Simple->value;
        }

        $intervalUnit = is_string($input['interval_unit'] ?? null) ? strtolower(trim($input['interval_unit'])) : (string) $base['interval_unit'];
        if (SimpleIntervalUnit::tryFrom($intervalUnit) === null) {
            $intervalUnit = SimpleIntervalUnit::Hours->value;
        }

        $graceUnit = is_string($input['grace_unit'] ?? null) ? strtolower(trim($input['grace_unit'])) : (string) $base['grace_unit'];
        if (!isset(self::GRACE_UNIT_MULTIPLIERS[$graceUnit])) {
            $graceUnit = 'minutes';
        }

        return [
            'location_id' => is_scalar($input['location_id'] ?? null) ? trim((string) $input['location_id']) : (string) $base['location_id'],
            'name' => is_string($input['name'] ?? null) ? $input['name'] : '',
            'placement' => is_string($input['placement'] ?? null) ? $input['placement'] : '',
            'slug' => is_string($input['slug'] ?? null) ? $input['slug'] : '',
            'description' => is_string($input['description'] ?? null) ? $input['description'] : '',
            'schedule_type' => $scheduleType,
            'interval_value' => is_scalar($input['interval_value'] ?? null) ? trim((string) $input['interval_value']) : (string) $base['interval_value'],
            'interval_unit' => $intervalUnit,
            'cron_expression' => is_string($input['cron_expression'] ?? null) ? $input['cron_expression'] : (string) $base['cron_expression'],
            'cron_timezone' => is_string($input['cron_timezone'] ?? null) && trim($input['cron_timezone']) !== ''
                ? trim($input['cron_timezone'])
                : (string) $base['cron_timezone'],
            'grace_value' => is_scalar($input['grace_value'] ?? null) ? trim((string) $input['grace_value']) : (string) $base['grace_value'],
            'grace_unit' => $graceUnit,
            'filter_only_post' => $this->toBool($input['filter_only_post'] ?? false),
            'filter_subject_keywords_fail' => is_string($input['filter_subject_keywords_fail'] ?? null) ? $input['filter_subject_keywords_fail'] : '',
            'filter_subject_keywords_success' => is_string($input['filter_subject_keywords_success'] ?? null) ? $input['filter_subject_keywords_success'] : '',
            'filter_subject_keywords_start' => is_string($input['filter_subject_keywords_start'] ?? null) ? $input['filter_subject_keywords_start'] : '',
            'filter_body_keywords_fail' => is_string($input['filter_body_keywords_fail'] ?? null) ? $input['filter_body_keywords_fail'] : '',
            'filter_body_keywords_success' => is_string($input['filter_body_keywords_success'] ?? null) ? $input['filter_body_keywords_success'] : '',
            'filter_body_keywords_start' => is_string($input['filter_body_keywords_start'] ?? null) ? $input['filter_body_keywords_start'] : '',
            'filter_allowed_senders' => is_string($input['filter_allowed_senders'] ?? null) ? $input['filter_allowed_senders'] : '',
        ];
    }

    /**
     * @return array{0: int, 1: SimpleIntervalUnit}
     */
    private function splitIntervalSeconds(int $seconds): array
    {
        $units = [
            SimpleIntervalUnit::Weeks,
            SimpleIntervalUnit::Days,
            SimpleIntervalUnit::Hours,
            SimpleIntervalUnit::Minutes,
        ];

        foreach ($units as $unit) {
            $perUnit = $unit->secondsPerUnit();
            if ($seconds >= $perUnit && $seconds % $perUnit === 0) {
                return [intdiv($seconds, $perUnit), $unit];
            }
        }

        return [max(1, (int) round($seconds / 60)), SimpleIntervalUnit::Minutes];
    }

    /**
     * @return array{0: int, 1: string}
     */
    private function splitGraceSeconds(int $seconds): array
    {
        if ($seconds === 0) {
            return [0, 'minutes'];
        }

        foreach (['days' => 86400, 'hours' => 3600, 'minutes' => 60, 'seconds' => 1] as $unit => $perUnit) {
            if ($seconds >= $perUnit && $seconds % $perUnit === 0) {
                return [intdiv($seconds, $perUnit), $unit];
            }
        }

        return [$seconds, 'seconds'];
    }

    /**
     * Berechnet eine initiale serverseitige Cron-Vorschau für das Formular (Progressive Enhancement ohne JS).
     *
     * @return array{description_de: string, timezone: string, upcoming_runs: list<array{local: string, utc: string}>}|null
     */
    private function buildInitialCronPreview(string $expression, string $timezone): ?array
    {
        if (trim($expression) === '') {
            return null;
        }

        try {
            $normalized = $this->scheduleService->validateCronExpression($expression, $timezone);
            $cleanTz = $this->scheduleService->validateTimezone($timezone);
            $description = $this->scheduleService->describeCronGerman($normalized, $cleanTz);
            $runsUtc = $this->scheduleService->getUpcomingCronRuns($normalized, $cleanTz, 5);
        } catch (ScheduleValidationException) {
            return null;
        }

        $localTz = new DateTimeZone($cleanTz);
        $upcoming = [];
        foreach ($runsUtc as $runUtc) {
            $upcoming[] = [
                'local' => $runUtc->setTimezone($localTz)->format('d.m.Y H:i:s (T)'),
                'utc' => $runUtc->format('Y-m-d\TH:i:s\Z'),
            ];
        }

        return [
            'description_de' => $description,
            'timezone' => $cleanTz,
            'upcoming_runs' => $upcoming,
        ];
    }

    /**
     * @param array<string, mixed> $input
     */
    private function hasStructuredFilterInput(array $input): bool
    {
        $structuredKeys = [
            'filter_only_post',
            'filter_subject_keywords_fail',
            'filter_subject_keywords_success',
            'filter_subject_keywords_start',
            'filter_body_keywords_fail',
            'filter_body_keywords_success',
            'filter_body_keywords_start',
            'filter_allowed_senders',
        ];

        foreach ($structuredKeys as $key) {
            if (array_key_exists($key, $input)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $input
     *
     * @return array<string, mixed>|null
     */
    private function buildStructuredFilterRules(array $input): ?array
    {
        $rules = [];

        if ($this->toBool($input['filter_only_post'] ?? false)) {
            $rules['only_post'] = true;
        }

        $keywordFieldMap = [
            'filter_subject_keywords_fail' => 'subject_keywords_fail',
            'filter_subject_keywords_success' => 'subject_keywords_success',
            'filter_subject_keywords_start' => 'subject_keywords_start',
            'filter_body_keywords_fail' => 'body_keywords_fail',
            'filter_body_keywords_success' => 'body_keywords_success',
            'filter_body_keywords_start' => 'body_keywords_start',
        ];

        foreach ($keywordFieldMap as $formField => $ruleKey) {
            $raw = is_string($input[$formField] ?? null) ? $input[$formField] : '';
            $items = $this->parseLineList($raw, false);
            if ($items !== []) {
                $rules[$ruleKey] = $items;
            }
        }

        $rawSenders = is_string($input['filter_allowed_senders'] ?? null) ? $input['filter_allowed_senders'] : '';
        $senders = $this->parseLineList($rawSenders, true);
        if ($senders !== []) {
            $rules['allowed_senders'] = $senders;
        }

        return $rules !== [] ? $rules : null;
    }

    /**
     * @return list<string>
     */
    private function parseLineList(string $raw, bool $splitCommaAndSemicolon): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", $raw);
        if ($splitCommaAndSemicolon) {
            $normalized = str_replace([',', ';'], "\n", $normalized);
        }

        $items = [];
        foreach (explode("\n", $normalized) as $line) {
            $trimmed = trim($line);
            if ($trimmed !== '') {
                $items[] = $trimmed;
            }
        }

        return array_values(array_unique($items));
    }

    private function resolveAppName(): string
    {
        $configured = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';

        return trim($configured) !== '' ? trim($configured) : 'Heartbeat Monitoring';
    }

    /**
     * @return array<string, mixed>
     */
    private function projectDevice(User $actor, Device $device, string $ip): array
    {
        $projected = $this->authorizationService->projectDeviceForUser($actor, $device, $ip);
        $projected['is_effectively_paused'] = $this->deviceService->isEffectivelyPaused($device);

        return $projected;
    }

    /**
     * @param list<string> $allowed
     *
     * @return array<string, mixed>
     */
    private function extractAllowed(ServerRequestInterface $request, array $allowed): array
    {
        $raw = $request->getParsedBody();
        /** @var array<string, mixed> $arr */
        $arr = is_array($raw) ? $raw : [];

        return $this->authorizationService->filterAllowedInputFields($arr, $allowed);
    }

    private function parseId(string $raw): ?int
    {
        if (preg_match('/^[1-9][0-9]*$/', $raw) !== 1) {
            return null;
        }

        return (int) $raw;
    }

    private function parseIntField(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^-?[0-9]+$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        return null;
    }

    private function parseDateTime(string $raw): ?DateTimeImmutable
    {
        if (preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/', $raw) !== 1) {
            return null;
        }

        try {
            return (new DateTimeImmutable($raw, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
        } catch (Exception) {
            return null;
        }
    }

    private function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return $value === 1;
    }

    private function getCsrfToken(ServerRequestInterface $request): string
    {
        $token = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        return is_string($token) ? $token : '';
    }

    private function getRemoteIp(ServerRequestInterface $request): string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : '127.0.0.1';
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    /**
     * @param array<string, mixed> $context
     */
    private function html(ResponseInterface $response, int $statusCode, string $template, array $context): ResponseInterface
    {
        $rendered = $this->twig->render($template, $context);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($rendered);

        return $response;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
