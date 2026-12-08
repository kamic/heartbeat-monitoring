<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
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

/**
 * HTTP-Controller für überwachte Geräte (`devices`, T3.3).
 *
 * - Lese-Endpunkte (`/devices`, `/devices/{id}`): IDOR- & BOPLA-geschützt (`ping_uuid`, `ping_token`
 *   und `filter_rules_json` werden für `Viewer` niemals ausgeliefert, ASVS V8.2.2 / V8.2.3).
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

    public function __construct(
        private DeviceService $deviceService,
        private AuthorizationService $authorizationService,
    ) {
    }

    public function listDevices(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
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
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['id'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $device = $this->deviceService->getForUser($actor, $deviceId, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, ['device' => $this->projectDevice($actor, $device, $ip)]);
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

        return $this->json($response, 201, ['device' => $this->projectDevice($actor, $device, $ip)]);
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
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        } catch (DeviceValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Gerät konnte nicht aktualisiert werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['device' => $this->projectDevice($actor, $device, $ip)]);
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
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, [
            'status' => 'ping_token_rotated',
            'device' => $this->projectDevice($actor, $device, $ip),
        ]);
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

        $input = $this->extractAllowed($request, ['is_paused', 'paused_until']);
        $paused = $this->toBool($input['is_paused'] ?? false);

        $pausedUntil = null;
        $rawPausedUntil = $input['paused_until'] ?? null;
        if ($paused && is_string($rawPausedUntil) && trim($rawPausedUntil) !== '') {
            $parsed = $this->parseDateTime(trim($rawPausedUntil));
            if ($parsed === null) {
                return $this->json($response, 422, [
                    'error' => 'Geräte-Pause konnte nicht gespeichert werden.',
                    'errors' => ['Ungültiges Datums-/Zeitformat für paused_until (ISO-8601 erwartet).'],
                ]);
            }
            $pausedUntil = $parsed;
        }

        $ip = $this->getRemoteIp($request);

        try {
            $device = $this->deviceService->setPause($actor, $deviceId, $paused, $pausedUntil, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        } catch (DeviceValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Geräte-Pause konnte nicht gespeichert werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, [
            'status' => $device->isPaused() ? 'paused' : 'resumed',
            'device' => $this->projectDevice($actor, $device, $ip),
        ]);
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

        try {
            $this->deviceService->delete($actor, $deviceId, $this->getRemoteIp($request));
        } catch (DeviceNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, ['status' => 'deleted', 'device_id' => $deviceId]);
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

    private function getRemoteIp(ServerRequestInterface $request): string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : '127.0.0.1';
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
