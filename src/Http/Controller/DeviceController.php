<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Device\DeviceDetailService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceNotFoundException;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Device\DeviceValidationException;
use App\Application\Service\Schedule\ScheduleService;
use App\Domain\Entity\Device;
use App\Domain\Entity\User;
use App\Domain\Enum\ScheduleType;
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
        'cron_expression',
        'cron_timezone',
        'grace_seconds',
        'filter_rules',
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
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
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
        ]);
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
            return $this->json($response, 422, [
                'error' => 'Gerät konnte nicht angelegt werden.',
                'errors' => $exception->getErrors(),
            ]);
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
            return $this->json($response, 422, [
                'error' => 'Gerät konnte nicht aktualisiert werden.',
                'errors' => $exception->getErrors(),
            ]);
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
        $cronExpression = is_string($input['cron_expression'] ?? null) ? $input['cron_expression'] : null;
        $cronTimezone = is_string($input['cron_timezone'] ?? null) && trim($input['cron_timezone']) !== ''
            ? $input['cron_timezone']
            : ScheduleService::DEFAULT_TIMEZONE;
        $graceSeconds = $this->parseIntField($input['grace_seconds'] ?? null) ?? 300;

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
