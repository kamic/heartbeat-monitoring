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
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use JsonException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Adapter 3 – Eigener strukturierter Custom-JSON-Metrik-Endpunkt (ADR-07, ADR-09, T4.4).
 *
 * Unterstützte Routen (`POST`):
 * - `POST /api/v1/heartbeat` mit `Authorization: Bearer <ping_token>` (bevorzugt, ASVS V14.2.1)
 * - `POST /api/v1/heartbeat/{token}` (Fallback für einfache Clients ohne Custom-Header)
 *
 * Striktes JSON-Schema (Whitelist, ASVS V1.1.1, V2.2.1, V2.3.2, V4.1.1, V15.3.3):
 * ```json
 * {
 *   "status": "up|down|start|log",
 *   "message": "Optionaler Status-/Logtext",
 *   "duration_ms": 1450,
 *   "exit_code": 0,
 *   "run_id": "optional-run-id",
 *   "metrics": {
 *     "disk_percent": { "value": 84.5, "unit": "%" },
 *     "raid_status": "ONLINE",
 *     "backup_ok": true
 *   }
 * }
 * ```
 * - Max. 50 Metriken pro Ping (`400` bei Überschreitung)
 * - Ungültiges JSON, unbekannte Felder oder falsche Typen -> `400 Bad Request`
 * - Übergroßer Body (> konfiguriertes Limit, Standard 10 KB) -> `413 Payload Too Large`
 */
final readonly class CustomApiHeartbeatAdapter implements HttpHeartbeatAdapterInterface
{
    private const int JSON_MAX_DEPTH = 16;
    private const int MAX_MESSAGE_LENGTH = 4000;
    private const int MAX_DURATION_MS = 86400000;
    private const string RUN_ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/';

    /** @var list<string> */
    private const array ALLOWED_ROOT_FIELDS = [
        'status',
        'message',
        'duration_ms',
        'exit_code',
        'run_id',
        'metrics',
    ];

    /** @var list<string> */
    private const array ALLOWED_METRIC_OBJECT_FIELDS = [
        'value',
        'unit',
    ];

    public function __construct(
        private DeviceService $deviceService,
        private HeartbeatIngestionService $ingestionService,
    ) {
    }

    public function getType(): HeartbeatAdapterType
    {
        return HeartbeatAdapterType::CustomApi;
    }

    public function getSettingKey(): string
    {
        return SettingsService::KEY_ENDPOINT_CUSTOM_API;
    }

    public function getLabel(): string
    {
        return 'Eigener JSON-Metrik-Endpunkt';
    }

    public function getDescription(): string
    {
        return 'Strukturierter JSON-Endpunkt (/api/v1/heartbeat mit Bearer-Token) für Status, Laufzeit und bis zu 50 Zusatzmetriken inkl. Schwellwert-Auswertung.';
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
        // 1. Authentifizierung: Bevorzugt `Authorization: Bearer <token>`, alternativ Pfad-Parameter `{token}`
        $bearerToken = $this->extractBearerToken($request);
        $pathToken = isset($routeArgs['token']) && trim($routeArgs['token']) !== ''
            ? trim($routeArgs['token'])
            : null;
        $hasPathToken = $pathToken !== null;
        $token = $bearerToken ?? $pathToken;

        if ($token === null) {
            return $this->json($response, 401, ['ok' => false, 'error' => 'Authentifizierung erforderlich.'])
                ->withHeader('WWW-Authenticate', 'Bearer');
        }

        $device = $this->deviceService->findByPingToken($token);
        if (!$device instanceof Device) {
            if (!$hasPathToken) {
                return $this->json($response, 401, ['ok' => false, 'error' => 'Ungültiges Token.'])
                    ->withHeader('WWW-Authenticate', 'Bearer');
            }

            return $this->json($response, 404, ['ok' => false, 'error' => 'Not Found']);
        }

        // 2. Content-Type prüfen (falls explizit gesetzt, muss `application/json` sein)
        $contentTypeHeader = trim($request->getHeaderLine('Content-Type'));
        if ($contentTypeHeader !== '') {
            $mediaType = strtolower(trim(explode(';', $contentTypeHeader, 2)[0]));
            if ($mediaType !== 'application/json') {
                return $this->json($response, 415, [
                    'ok' => false,
                    'error' => 'Content-Type muss application/json sein.',
                ]);
            }
        }

        // 3. Body speichersicher und strikt begrenzt einlesen (> Limit -> 413 Payload Too Large)
        try {
            $bodyRead = $this->ingestionService->readBoundedBody($request->getBody(), rejectIfExceeded: true);
        } catch (HeartbeatPayloadTooLargeException $exception) {
            return $this->json($response, 413, [
                'ok' => false,
                'error' => sprintf('Request-Body überschreitet das Limit von %d Bytes.', $exception->getMaxBytes()),
            ]);
        }

        // 4. Striktes JSON-Parsing & Schema-Validierung
        $parsed = $this->parseAndValidateJson($bodyRead['body']);
        if ($parsed['errors'] !== []) {
            return $this->json($response, 400, [
                'ok' => false,
                'error' => $parsed['errors'][0],
                'errors' => $parsed['errors'],
            ]);
        }

        $payload = new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            signal: $parsed['signal'],
            exitCode: $parsed['exitCode'],
            durationMs: $parsed['durationMs'],
            remoteIp: $this->getRemoteIp($request),
            userAgent: $this->getUserAgent($request),
            httpMethod: strtoupper($request->getMethod()),
            rawBody: $parsed['message'],
            runId: $parsed['runId'],
            metrics: $parsed['metrics'],
            rejectOversizedBody: true,
        );

        try {
            $result = $this->ingestionService->ingest($device, $payload);
        } catch (HeartbeatAdapterDisabledException) {
            return $this->json($response, 404, ['ok' => false, 'error' => 'Not Found']);
        } catch (HeartbeatRateLimitException $exception) {
            return $this->json($response, 429, ['ok' => false, 'error' => 'Too Many Requests'])
                ->withHeader('Retry-After', (string) $exception->getRetryAfterSeconds());
        } catch (HeartbeatPayloadTooLargeException) {
            return $this->json($response, 413, ['ok' => false, 'error' => 'Payload Too Large']);
        } catch (HeartbeatValidationException $exception) {
            return $this->json($response, 400, [
                'ok' => false,
                'error' => $exception->getMessage(),
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, [
            'ok' => true,
            'status' => $result->newStatus->value,
            'signal' => $result->effectiveSignal->value,
            'metrics_stored' => $result->metricsStoredCount,
            'triggered_rules' => count($result->metricEvaluation->matches),
        ]);
    }

    /**
     * @return array{
     *     signal: PingSignalType,
     *     message: ?string,
     *     durationMs: ?int,
     *     exitCode: ?int,
     *     runId: ?string,
     *     metrics: list<MetricValue>,
     *     errors: list<string>
     * }
     */
    private function parseAndValidateJson(string $rawBody): array
    {
        $emptyResult = [
            'signal' => PingSignalType::Success,
            'message' => null,
            'durationMs' => null,
            'exitCode' => null,
            'runId' => null,
            'metrics' => [],
            'errors' => [],
        ];

        $trimmed = trim($rawBody);
        if ($trimmed === '' || !str_starts_with($trimmed, '{')) {
            $emptyResult['errors'] = ['Request-Body muss ein gültiges JSON-Objekt sein.'];

            return $emptyResult;
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($trimmed, true, self::JSON_MAX_DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $emptyResult['errors'] = ['Ungültiges JSON im Request-Body.'];

            return $emptyResult;
        }

        if (!is_array($decoded)) {
            $emptyResult['errors'] = ['Request-Body muss ein JSON-Objekt sein.'];

            return $emptyResult;
        }

        /** @var array<string, mixed> $data */
        $data = $decoded;
        $errors = [];

        // Whitelist-Prüfung auf unbekannte Root-Schlüssel (ASVS V2.2.1 / V15.3.3)
        $unknownKeys = array_diff(array_keys($data), self::ALLOWED_ROOT_FIELDS);
        if ($unknownKeys !== []) {
            $errors[] = 'Unbekannte Felder im JSON-Body angegeben.';
        }

        // `exit_code` (optional, 0..255)
        $exitCode = null;
        if (array_key_exists('exit_code', $data) && $data['exit_code'] !== null) {
            if (!is_int($data['exit_code']) || $data['exit_code'] < 0 || $data['exit_code'] > 255) {
                $errors[] = 'exit_code muss eine Ganzzahl zwischen 0 und 255 sein.';
            } else {
                $exitCode = $data['exit_code'];
            }
        }

        // `status` (optional, Standard: up bzw. abgeleitet aus exit_code)
        $signal = PingSignalType::Success;
        if (array_key_exists('status', $data) && $data['status'] !== null) {
            if (!is_string($data['status'])) {
                $errors[] = 'status muss eine Zeichenkette sein (up, down, start oder log).';
            } else {
                $mapped = $this->mapStatusToSignal($data['status']);
                if (!$mapped instanceof PingSignalType) {
                    $errors[] = 'Ungültiger status-Wert (erlaubt: up, ok, success, down, fail, error, start, log).';
                } else {
                    $signal = $mapped;
                }
            }
        } elseif ($exitCode !== null) {
            $signal = $exitCode === 0 ? PingSignalType::Success : PingSignalType::Fail;
        }

        // `message` (optional, String max. 4000 Zeichen, keine NUL-Bytes)
        $message = null;
        if (array_key_exists('message', $data) && $data['message'] !== null) {
            if (!is_string($data['message'])) {
                $errors[] = 'message muss eine Zeichenkette sein.';
            } elseif (str_contains($data['message'], "\0")) {
                $errors[] = 'message darf keine NUL-Bytes enthalten.';
            } elseif (mb_strlen($data['message'], 'UTF-8') > self::MAX_MESSAGE_LENGTH) {
                $errors[] = sprintf('message darf maximal %d Zeichen lang sein.', self::MAX_MESSAGE_LENGTH);
            } else {
                $cleanMsg = trim($data['message']);
                $message = $cleanMsg !== '' ? $cleanMsg : null;
            }
        }

        // `duration_ms` (optional, Ganzzahl 0..86400000)
        $durationMs = null;
        if (array_key_exists('duration_ms', $data) && $data['duration_ms'] !== null) {
            if (!is_int($data['duration_ms']) || $data['duration_ms'] < 0 || $data['duration_ms'] > self::MAX_DURATION_MS) {
                $errors[] = sprintf('duration_ms muss eine Ganzzahl zwischen 0 und %d sein.', self::MAX_DURATION_MS);
            } else {
                $durationMs = $data['duration_ms'];
            }
        }

        // `run_id` (optional, 1..64 Zeichen)
        $runId = null;
        if (array_key_exists('run_id', $data) && $data['run_id'] !== null) {
            if (!is_string($data['run_id']) || preg_match(self::RUN_ID_PATTERN, trim($data['run_id'])) !== 1) {
                $errors[] = 'run_id muss 1 bis 64 Zeichen aus a-z, A-Z, 0-9, Punkt, Unterstrich oder Bindestrich enthalten.';
            } else {
                $runId = trim($data['run_id']);
            }
        }

        // `metrics` (optional, JSON-Objekt mit max. 50 Einträgen: Skalar oder {value, unit})
        $metrics = [];
        if (array_key_exists('metrics', $data) && $data['metrics'] !== null) {
            if (!is_array($data['metrics']) || ($data['metrics'] !== [] && array_is_list($data['metrics']))) {
                $errors[] = 'metrics muss ein JSON-Objekt (Schlüssel-Wert-Zuordnung) sein.';
            } elseif (count($data['metrics']) > MetricRuleService::MAX_METRICS_PER_PING) {
                $errors[] = sprintf(
                    'Es sind maximal %d Metriken pro Ping zulässig.',
                    MetricRuleService::MAX_METRICS_PER_PING,
                );
            } else {
                foreach ($data['metrics'] as $metricKey => $metricRaw) {
                    if (!is_string($metricKey) || preg_match(MetricRuleService::METRIC_KEY_PATTERN, $metricKey) !== 1) {
                        $errors[] = 'Ungültiger Metrik-Schlüssel in metrics.';
                        continue;
                    }

                    $parsedMetric = $this->parseMetricEntry($metricKey, $metricRaw, $errors);
                    if ($parsedMetric instanceof MetricValue) {
                        $metrics[] = $parsedMetric;
                    }
                }
            }
        }

        return [
            'signal' => $signal,
            'message' => $message,
            'durationMs' => $durationMs,
            'exitCode' => $exitCode,
            'runId' => $runId,
            'metrics' => $metrics,
            'errors' => $errors,
        ];
    }

    /**
     * @param list<string> $errors
     */
    private function parseMetricEntry(string $metricKey, mixed $raw, array &$errors): ?MetricValue
    {
        if (is_int($raw) || is_float($raw) || is_string($raw) || is_bool($raw)) {
            return $this->buildValidatedMetricValue($metricKey, $raw, null, $errors);
        }

        if (!is_array($raw) || array_is_list($raw)) {
            $errors[] = sprintf('Metrik "%s" muss ein Skalarwert oder ein Objekt {"value": ..., "unit": ...} sein.', $metricKey);

            return null;
        }

        /** @var array<string, mixed> $entry */
        $entry = $raw;
        $unknown = array_diff(array_keys($entry), self::ALLOWED_METRIC_OBJECT_FIELDS);
        if ($unknown !== []) {
            $errors[] = sprintf('Metrik "%s" enthält unbekannte Felder (erlaubt: value, unit).', $metricKey);

            return null;
        }

        if (!array_key_exists('value', $entry)) {
            $errors[] = sprintf('Metrik "%s" muss das Pflichtfeld "value" enthalten.', $metricKey);

            return null;
        }

        $value = $entry['value'];
        if (!is_int($value) && !is_float($value) && !is_string($value) && !is_bool($value)) {
            $errors[] = sprintf('Metrik "%s": value muss Zahl, Zeichenkette oder Boolean sein.', $metricKey);

            return null;
        }

        $unit = null;
        if (array_key_exists('unit', $entry) && $entry['unit'] !== null) {
            if (!is_string($entry['unit'])) {
                $errors[] = sprintf('Metrik "%s": unit muss eine Zeichenkette sein.', $metricKey);

                return null;
            }
            $cleanUnit = trim($entry['unit']);
            if ($cleanUnit !== '') {
                if (
                    preg_match('/[\x00-\x1F\x7F]/', $cleanUnit) === 1
                    || mb_strlen($cleanUnit, 'UTF-8') > HeartbeatIngestionService::MAX_METRIC_UNIT_LENGTH
                ) {
                    $errors[] = sprintf(
                        'Metrik "%s": unit ist ungültig oder länger als %d Zeichen.',
                        $metricKey,
                        HeartbeatIngestionService::MAX_METRIC_UNIT_LENGTH,
                    );

                    return null;
                }
                $unit = $cleanUnit;
            }
        }

        return $this->buildValidatedMetricValue($metricKey, $value, $unit, $errors);
    }

    /**
     * @param list<string> $errors
     */
    private function buildValidatedMetricValue(
        string $metricKey,
        int|float|string|bool $value,
        ?string $unit,
        array &$errors,
    ): ?MetricValue {
        if (is_float($value) && !is_finite($value)) {
            $errors[] = sprintf('Metrik "%s": value ist keine gültige endliche Zahl.', $metricKey);

            return null;
        }

        if (is_string($value)) {
            if (str_contains($value, "\0")) {
                $errors[] = sprintf('Metrik "%s": value darf keine NUL-Bytes enthalten.', $metricKey);

                return null;
            }
            if (mb_strlen($value, 'UTF-8') > HeartbeatIngestionService::MAX_METRIC_TEXT_LENGTH) {
                $errors[] = sprintf(
                    'Metrik "%s": Textwert darf maximal %d Zeichen lang sein.',
                    $metricKey,
                    HeartbeatIngestionService::MAX_METRIC_TEXT_LENGTH,
                );

                return null;
            }
        }

        return MetricValue::fromScalar($metricKey, $value, $unit);
    }

    private function mapStatusToSignal(string $rawStatus): ?PingSignalType
    {
        return match (strtolower(trim($rawStatus))) {
            'up', 'ok', 'success' => PingSignalType::Success,
            'down', 'fail', 'error' => PingSignalType::Fail,
            'start' => PingSignalType::Start,
            'log' => PingSignalType::Log,
            default => null,
        };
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
