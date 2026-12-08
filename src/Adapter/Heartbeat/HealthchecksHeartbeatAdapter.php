<?php

declare(strict_types=1);

namespace App\Adapter\Heartbeat;

use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatAdapterDisabledException;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Heartbeat\HeartbeatPayloadTooLargeException;
use App\Application\Service\Heartbeat\HeartbeatRateLimitException;
use App\Application\Service\Heartbeat\HeartbeatValidationException;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Adapter 1 – Healthchecks.io-kompatibler HTTP-Endpunkt (ADR-07, ADR-08, T4.2).
 *
 * Unterstützte Routen (`GET`, `POST`, `HEAD`):
 * - `/ping/{uuid}` (+ `/start`, `/fail`, `/log`, `/{exit_code}`)
 * - `/ping/{ping_key}/{slug}` (+ `/start`, `/fail`, `/log`, `/{exit_code}`)
 * - Optional mit `Authorization: Bearer <uuid|ping_token>` auf `/ping` (+ `/start|fail|log|{exit_code}`)
 *   oder `Authorization: Bearer <location_ping_key>` auf `/ping/{slug}` (+ `/start|fail|log|{exit_code}`)
 * - Query-Parameter `?rid=<run_id>` für präzise `start → success/fail` Laufzeitberechnung in ms
 * - Filter-Regeln (`only_post`, Keywords) werden über `HeartbeatIngestionService` durchgesetzt
 *
 * Sicherheitsgarantien (OWASP ASVS 5.0.0 V1.1.1, V2.2.1, V4.1.1, V14.2.1):
 * - Unbekannte/ungültige Tokens liefern konsistent generisches `404 Not Found` ohne Informationsleck
 * - `HEAD`-Antworten liefern strikt leeren Body
 * - Keine Cookies, strikte Eingabevalidierung für `exit_code` (0..255) & `rid`
 */
final readonly class HealthchecksHeartbeatAdapter implements HttpHeartbeatAdapterInterface
{
    private const string UUID_V4_PATTERN = '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/';
    private const string RUN_ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/';

    public function __construct(
        private DeviceService $deviceService,
        private HeartbeatIngestionService $ingestionService,
    ) {
    }

    public function getType(): HeartbeatAdapterType
    {
        return HeartbeatAdapterType::Healthchecks;
    }

    public function getSettingKey(): string
    {
        return SettingsService::KEY_ENDPOINT_HEALTHCHECKS;
    }

    public function getLabel(): string
    {
        return 'Healthchecks.io';
    }

    public function getDescription(): string
    {
        return 'Healthchecks.io-kompatible Ping-URLs (/ping/{uuid} und /ping/{ping_key}/{slug} inkl. /start, /fail, /log, /{exit_code}).';
    }

    public function isHttpEndpoint(): bool
    {
        return true;
    }

    /**
     * @param array<string, string> $routeArgs
     */
    public function handleHttpRequest(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $routeArgs = [],
    ): ResponseInterface {
        $method = strtoupper($request->getMethod());
        $isHead = $method === 'HEAD';

        $resolved = $this->resolveTargetAndAction($request, $routeArgs);
        if ($resolved === null) {
            return $this->plainText($response, 404, 'Not Found', $isHead);
        }

        if ($resolved['error'] !== null) {
            return $this->plainText($response, $resolved['error'], $resolved['error'] === 400 ? 'Bad Request' : 'Not Found', $isHead);
        }

        $device = $resolved['device'];
        if (!$device instanceof Device) {
            return $this->plainText($response, 404, 'Not Found', $isHead);
        }

        // Optionaler Query-Parameter `rid` (Run-ID zur Laufzeitberechnung)
        $ridResult = $this->extractRunId($request);
        if ($ridResult['invalid']) {
            return $this->plainText($response, 400, 'Bad Request', $isHead);
        }
        $runId = $ridResult['runId'];

        // Body speichersicher und begrenzt einlesen (bei HEAD leer)
        $rawBody = null;
        if (!$isHead) {
            $bodyRead = $this->ingestionService->readBoundedBody($request->getBody(), rejectIfExceeded: false);
            if ($bodyRead['body'] !== '') {
                $rawBody = $bodyRead['body'];
            }
        }

        $payload = new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: $resolved['signal'],
            exitCode: $resolved['exitCode'],
            remoteIp: $this->getRemoteIp($request),
            userAgent: $this->getUserAgent($request),
            httpMethod: $method,
            rawBody: $rawBody,
            runId: $runId,
            rejectOversizedBody: false,
        );

        try {
            $this->ingestionService->ingest($device, $payload);
        } catch (HeartbeatAdapterDisabledException) {
            return $this->plainText($response, 404, 'Not Found', $isHead);
        } catch (HeartbeatRateLimitException $exception) {
            return $this->plainText($response, 429, 'Too Many Requests', $isHead)
                ->withHeader('Retry-After', (string) $exception->getRetryAfterSeconds());
        } catch (HeartbeatPayloadTooLargeException) {
            return $this->plainText($response, 413, 'Payload Too Large', $isHead);
        } catch (HeartbeatValidationException) {
            return $this->plainText($response, 400, 'Bad Request', $isHead);
        }

        return $this->plainText($response, 200, 'OK', $isHead);
    }

    /**
     * Löst Gerät, Signal-Typ und optionalen Exit-Code eindeutig für alle Healthchecks-Routenvarianten auf.
     *
     * @param array<string, string> $routeArgs
     *
     * @return array{device: ?Device, signal: PingSignalType, exitCode: ?int, error: ?int}|null
     */
    private function resolveTargetAndAction(ServerRequestInterface $request, array $routeArgs): ?array
    {
        $seg1 = isset($routeArgs['seg1']) && $routeArgs['seg1'] !== '' ? $routeArgs['seg1'] : null;
        $seg2 = isset($routeArgs['seg2']) && $routeArgs['seg2'] !== '' ? $routeArgs['seg2'] : null;
        $seg3 = isset($routeArgs['seg3']) && $routeArgs['seg3'] !== '' ? $routeArgs['seg3'] : null;
        $bearerToken = $this->extractBearerToken($request);

        // Fall 0: `/ping` mit `Authorization: Bearer <uuid|ping_token>`
        if ($seg1 === null) {
            if ($bearerToken === null) {
                return null;
            }

            $device = $this->findDeviceByBearerToken($bearerToken);

            return [
                'device' => $device,
                'signal' => PingSignalType::Success,
                'exitCode' => null,
                'error' => null,
            ];
        }

        // Fall 1: `/ping/{seg1}`
        if ($seg2 === null) {
            // 1a. `/ping/{uuid}`
            if ($this->isUuidV4($seg1)) {
                return [
                    'device' => $this->deviceService->findByPingUuid($seg1),
                    'signal' => PingSignalType::Success,
                    'exitCode' => null,
                    'error' => null,
                ];
            }

            // 1b. Mit Bearer-Header: entweder `/ping/{action}` (Device-Token) oder `/ping/{slug}` (Standort-Ping-Key)
            if ($bearerToken !== null) {
                $parsedAction = $this->parseActionSegment($seg1);
                if ($parsedAction !== null) {
                    $device = $this->findDeviceByBearerToken($bearerToken);
                    if ($device instanceof Device) {
                        return [
                            'device' => $device,
                            'signal' => $parsedAction['signal'],
                            'exitCode' => $parsedAction['exitCode'],
                            'error' => null,
                        ];
                    }
                }

                $deviceBySlug = $this->deviceService->findByLocationPingKeyAndSlug($bearerToken, $seg1);
                if ($deviceBySlug instanceof Device) {
                    return [
                        'device' => $deviceBySlug,
                        'signal' => PingSignalType::Success,
                        'exitCode' => null,
                        'error' => null,
                    ];
                }
            }

            return null;
        }

        // Fall 2: `/ping/{seg1}/{seg2}`
        if ($seg3 === null) {
            // 2a. `/ping/{uuid}/{action}` (start, fail, log, 0..255)
            if ($this->isUuidV4($seg1)) {
                $parsedAction = $this->parseActionSegment($seg2);
                if ($parsedAction === null) {
                    return ['device' => null, 'signal' => PingSignalType::Success, 'exitCode' => null, 'error' => 400];
                }

                return [
                    'device' => $this->deviceService->findByPingUuid($seg1),
                    'signal' => $parsedAction['signal'],
                    'exitCode' => $parsedAction['exitCode'],
                    'error' => null,
                ];
            }

            // 2b. Optional mit `Authorization: Bearer <ping_key>`: `/ping/{slug}/{action}`
            if ($bearerToken !== null) {
                $parsedAction = $this->parseActionSegment($seg2);
                if ($parsedAction !== null) {
                    $deviceByBearerSlug = $this->deviceService->findByLocationPingKeyAndSlug($bearerToken, $seg1);
                    if ($deviceByBearerSlug instanceof Device) {
                        return [
                            'device' => $deviceByBearerSlug,
                            'signal' => $parsedAction['signal'],
                            'exitCode' => $parsedAction['exitCode'],
                            'error' => null,
                        ];
                    }
                }
            }

            // 2c. Standard `/ping/{ping_key}/{slug}`
            return [
                'device' => $this->deviceService->findByLocationPingKeyAndSlug($seg1, $seg2),
                'signal' => PingSignalType::Success,
                'exitCode' => null,
                'error' => null,
            ];
        }

        // Fall 3: `/ping/{ping_key}/{slug}/{action}`
        $parsedAction = $this->parseActionSegment($seg3);
        if ($parsedAction === null) {
            return ['device' => null, 'signal' => PingSignalType::Success, 'exitCode' => null, 'error' => 400];
        }

        return [
            'device' => $this->deviceService->findByLocationPingKeyAndSlug($seg1, $seg2),
            'signal' => $parsedAction['signal'],
            'exitCode' => $parsedAction['exitCode'],
            'error' => null,
        ];
    }

    /**
     * @return array{signal: PingSignalType, exitCode: ?int}|null
     */
    private function parseActionSegment(string $segment): ?array
    {
        $normalized = strtolower(trim($segment));

        if ($normalized === 'start') {
            return ['signal' => PingSignalType::Start, 'exitCode' => null];
        }

        if ($normalized === 'fail') {
            return ['signal' => PingSignalType::Fail, 'exitCode' => null];
        }

        if ($normalized === 'log') {
            return ['signal' => PingSignalType::Log, 'exitCode' => null];
        }

        if (preg_match('/^(?:0|[1-9][0-9]{0,2})$/', $normalized) === 1) {
            $exitCode = (int) $normalized;
            if ($exitCode >= 0 && $exitCode <= 255) {
                return [
                    'signal' => $exitCode === 0 ? PingSignalType::Success : PingSignalType::Fail,
                    'exitCode' => $exitCode,
                ];
            }
        }

        return null;
    }

    private function findDeviceByBearerToken(string $token): ?Device
    {
        if ($this->isUuidV4($token)) {
            return $this->deviceService->findByPingUuid($token);
        }

        return $this->deviceService->findByPingToken($token);
    }

    private function isUuidV4(string $value): bool
    {
        return preg_match(self::UUID_V4_PATTERN, $value) === 1;
    }

    private function extractBearerToken(ServerRequestInterface $request): ?string
    {
        $header = trim($request->getHeaderLine('Authorization'));
        if ($header === '') {
            return null;
        }

        if (preg_match('/^Bearer\s+([^\s\x00-\x1F\x7F]+)$/i', $header, $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    /**
     * @return array{runId: ?string, invalid: bool}
     */
    private function extractRunId(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();

        if (!array_key_exists('rid', $query)) {
            return ['runId' => null, 'invalid' => false];
        }

        $raw = $query['rid'];
        if (!is_string($raw)) {
            return ['runId' => null, 'invalid' => true];
        }

        $trimmed = trim($raw);
        if ($trimmed === '') {
            return ['runId' => null, 'invalid' => false];
        }

        if (preg_match(self::RUN_ID_PATTERN, $trimmed) !== 1) {
            return ['runId' => null, 'invalid' => true];
        }

        return ['runId' => $trimmed, 'invalid' => false];
    }

    private function getRemoteIp(ServerRequestInterface $request): ?string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : null;
    }

    private function getUserAgent(ServerRequestInterface $request): ?string
    {
        $ua = trim($request->getHeaderLine('User-Agent'));

        return $ua !== '' ? $ua : null;
    }

    private function plainText(ResponseInterface $response, int $statusCode, string $body, bool $isHead): ResponseInterface
    {
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/plain; charset=UTF-8');

        if (!$isHead) {
            $response->getBody()->write($body);
        }

        return $response;
    }
}
