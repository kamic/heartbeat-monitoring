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
 * Adapter 4 – Generischer Webhook-Endpunkt für Synology, TrueNAS, Proxmox, Home Assistant u. a. (ADR-07, T4.5).
 *
 * Unterstützte Routen (`POST`, `GET`):
 * - `/webhook/{token}`
 * - Optional `/webhook` mit `Authorization: Bearer <ping_token>` (ASVS V14.2.1)
 *
 * Sichere Datenverarbeitung (OWASP ASVS 5.0.0 V1.1.1, V1.5.2, V2.2.1, V4.1.1):
 * - Akzeptiert ausschließlich `application/json`, `application/x-www-form-urlencoded` und `text/plain`
 *   (andere Medientypen wie XML/Objekt-Serialisierung werden mit `415` abgelehnt – kein `unserialize()`, kein XXE)
 * - Extrahiert optionale Status-/Severity-, Titel-/Subject-, `duration_ms`-, `exit_code`- und `metrics`-Felder
 * - Übergibt Subject & Body an `HeartbeatIngestionService` inkl. `PingFilterService` (`only_post` & Keywords)
 *   sowie Metrik-Schwellwert-Auswertung
 */
final readonly class WebhookHeartbeatAdapter implements HttpHeartbeatAdapterInterface
{
    private const int JSON_MAX_DEPTH = 16;
    private const int MAX_DURATION_MS = 86400000;
    private const int MAX_FORM_FIELDS = 100;

    /** @var list<string> */
    private const array ALLOWED_MEDIA_TYPES = [
        'application/json',
        'application/x-www-form-urlencoded',
        'text/plain',
    ];

    /** @var list<string> */
    private const array SUBJECT_CANDIDATE_KEYS = [
        'subject',
        'title',
        'event',
        'headline',
    ];

    public function __construct(
        private DeviceService $deviceService,
        private HeartbeatIngestionService $ingestionService,
    ) {
    }

    public function getType(): HeartbeatAdapterType
    {
        return HeartbeatAdapterType::Webhook;
    }

    public function getSettingKey(): string
    {
        return SettingsService::KEY_ENDPOINT_WEBHOOK;
    }

    public function getLabel(): string
    {
        return 'Generischer Webhook';
    }

    public function getDescription(): string
    {
        return 'Flexibler Webhook (/webhook/{token}) für JSON, Form-URL-Encoded und Plaintext (z. B. Synology, TrueNAS, Proxmox, Home Assistant) mit Filter-Regeln.';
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
        $token = $this->extractBearerToken($request)
            ?? (isset($routeArgs['token']) && trim($routeArgs['token']) !== '' ? trim($routeArgs['token']) : null);

        if ($token === null) {
            return $this->json($response, 404, ['ok' => false, 'error' => 'Not Found']);
        }

        $device = $this->deviceService->findByPingToken($token);
        if (!$device instanceof Device) {
            return $this->json($response, 404, ['ok' => false, 'error' => 'Not Found']);
        }

        // Content-Type-Whitelist prüfen (ASVS V1.5.2)
        $mediaType = $this->resolveMediaType($request);
        if ($mediaType === null) {
            return $this->json($response, 415, [
                'ok' => false,
                'error' => 'Nicht unterstützter Content-Type (erlaubt: application/json, application/x-www-form-urlencoded, text/plain).',
            ]);
        }

        // Body speichersicher einlesen (JSON strikt begrenzen, Text/Form sauber kappen)
        try {
            $bodyRead = $this->ingestionService->readBoundedBody(
                $request->getBody(),
                rejectIfExceeded: $mediaType === 'application/json',
            );
        } catch (HeartbeatPayloadTooLargeException $exception) {
            return $this->json($response, 413, [
                'ok' => false,
                'error' => sprintf('Request-Body überschreitet das Limit von %d Bytes.', $exception->getMaxBytes()),
            ]);
        }

        $rawBody = $bodyRead['body'];

        // Strukturierte Daten je nach Medientyp sicher extrahieren
        $extracted = match ($mediaType) {
            'application/json' => $this->extractFromJson($rawBody),
            'application/x-www-form-urlencoded' => $this->extractFromForm($request, $rawBody),
            default => $this->extractFromPlainText($request, $rawBody),
        };

        if ($extracted['error'] !== null) {
            return $this->json($response, 400, ['ok' => false, 'error' => $extracted['error']]);
        }

        $payload = new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Webhook,
            signal: $extracted['signal'],
            exitCode: $extracted['exitCode'],
            durationMs: $extracted['durationMs'],
            remoteIp: $this->getRemoteIp($request),
            userAgent: $this->getUserAgent($request),
            httpMethod: strtoupper($request->getMethod()),
            subject: $extracted['subject'],
            rawBody: $extracted['bodyText'],
            metrics: $extracted['metrics'],
            rejectOversizedBody: false,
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
        ]);
    }

    /**
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function extractFromJson(string $rawBody): array
    {
        $trimmed = trim($rawBody);
        if ($trimmed === '') {
            return $this->emptyExtracted();
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($trimmed, true, self::JSON_MAX_DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->errorExtracted('Ungültiges JSON im Webhook-Body.');
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            return $this->errorExtracted('JSON-Webhook-Body muss ein JSON-Objekt sein.');
        }

        /** @var array<string, mixed> $data */
        $data = $decoded;

        return $this->extractFromStructuredArray($data, $trimmed);
    }

    /**
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function extractFromForm(ServerRequestInterface $request, string $rawBody): array
    {
        /** @var array<string, mixed> $data */
        $data = [];

        $parsedBody = $request->getParsedBody();
        if (is_array($parsedBody) && $parsedBody !== []) {
            foreach ($parsedBody as $k => $v) {
                if (is_string($k)) {
                    $data[$k] = $v;
                }
            }
        } elseif (trim($rawBody) !== '') {
            /** @var array<int|string, mixed> $parsed */
            $parsed = [];
            parse_str($rawBody, $parsed);
            foreach ($parsed as $k => $v) {
                if (is_string($k)) {
                    $data[$k] = $v;
                }
            }
        }

        // Query-Parameter ergänzen, falls im Form-Body nicht vorhanden
        foreach ($request->getQueryParams() as $k => $v) {
            if (is_string($k) && !array_key_exists($k, $data)) {
                $data[$k] = $v;
            }
        }

        if (count($data) > self::MAX_FORM_FIELDS) {
            return $this->errorExtracted(sprintf('Maximal %d Formularfelder pro Webhook zulässig.', self::MAX_FORM_FIELDS));
        }

        $bodyText = trim($rawBody) !== ''
            ? $rawBody
            : $this->synthesizeBodyFromArray($data);

        return $this->extractFromStructuredArray($data, $bodyText);
    }

    /**
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function extractFromPlainText(ServerRequestInterface $request, string $rawBody): array
    {
        $query = $request->getQueryParams();
        /** @var array<string, mixed> $queryMap */
        $queryMap = [];
        foreach ($query as $k => $v) {
            if (is_string($k)) {
                $queryMap[$k] = $v;
            }
        }

        $trimmedBody = trim($rawBody);
        $bodyText = $trimmedBody !== '' ? $rawBody : $this->synthesizeBodyFromArray($queryMap);

        return $this->extractFromStructuredArray($queryMap, $bodyText);
    }

    /**
     * @param array<string, mixed> $data
     *
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function extractFromStructuredArray(array $data, ?string $rawBodyText): array
    {
        $subject = $this->extractSubject($data);
        $exitCode = $this->extractIntInRange($data['exit_code'] ?? null, 0, 255);
        $durationMs = $this->extractIntInRange($data['duration_ms'] ?? null, 0, self::MAX_DURATION_MS);
        $signal = $this->extractSignal($data, $exitCode);

        $metricsResult = $this->extractMetrics($data['metrics'] ?? null);
        if ($metricsResult['error'] !== null) {
            return $this->errorExtracted($metricsResult['error']);
        }

        $bodyText = $rawBodyText !== null && trim($rawBodyText) !== '' ? $rawBodyText : null;

        return [
            'signal' => $signal,
            'subject' => $subject,
            'bodyText' => $bodyText,
            'exitCode' => $exitCode,
            'durationMs' => $durationMs,
            'metrics' => $metricsResult['metrics'],
            'error' => null,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    private function extractSubject(array $data): ?string
    {
        foreach (self::SUBJECT_CANDIDATE_KEYS as $key) {
            if (isset($data[$key]) && is_string($data[$key])) {
                $trimmed = trim($data[$key]);
                if ($trimmed !== '') {
                    return $trimmed;
                }
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $data
     */
    private function extractSignal(array $data, ?int $exitCode): PingSignalType
    {
        foreach (['status', 'state', 'result'] as $key) {
            if (isset($data[$key]) && is_string($data[$key])) {
                $mapped = match (strtolower(trim($data[$key]))) {
                    'up', 'ok', 'success', 'succeeded', 'resolved', 'healthy', 'online' => PingSignalType::Success,
                    'down', 'fail', 'failed', 'error', 'critical', 'alert', 'firing', 'degraded', 'offline' => PingSignalType::Fail,
                    'start', 'started', 'running' => PingSignalType::Start,
                    'log' => PingSignalType::Log,
                    default => null,
                };
                if ($mapped instanceof PingSignalType) {
                    return $mapped;
                }
            }
        }

        // TrueNAS (`level: CRITICAL`) / Proxmox (`severity: error|info`)
        foreach (['severity', 'level'] as $key) {
            if (isset($data[$key]) && is_string($data[$key])) {
                $mapped = match (strtolower(trim($data[$key]))) {
                    'critical', 'error', 'alert', 'emergency', 'fatal' => PingSignalType::Fail,
                    'info', 'notice', 'ok' => PingSignalType::Success,
                    default => null,
                };
                if ($mapped instanceof PingSignalType) {
                    return $mapped;
                }
            }
        }

        if ($exitCode !== null) {
            return $exitCode === 0 ? PingSignalType::Success : PingSignalType::Fail;
        }

        return PingSignalType::Success;
    }

    /**
     * @return array{metrics: list<MetricValue>, error: ?string}
     */
    private function extractMetrics(mixed $rawMetrics): array
    {
        if ($rawMetrics === null || !is_array($rawMetrics) || $rawMetrics === []) {
            return ['metrics' => [], 'error' => null];
        }

        if (array_is_list($rawMetrics)) {
            return ['metrics' => [], 'error' => 'metrics muss ein Objekt (Schlüssel-Wert-Zuordnung) sein.'];
        }

        if (count($rawMetrics) > MetricRuleService::MAX_METRICS_PER_PING) {
            return [
                'metrics' => [],
                'error' => sprintf('Es sind maximal %d Metriken pro Webhook zulässig.', MetricRuleService::MAX_METRICS_PER_PING),
            ];
        }

        $metrics = [];
        foreach ($rawMetrics as $key => $value) {
            if (!is_string($key) || preg_match(MetricRuleService::METRIC_KEY_PATTERN, $key) !== 1) {
                continue;
            }

            if (is_int($value) || is_float($value) || is_string($value) || is_bool($value)) {
                if (is_float($value) && !is_finite($value)) {
                    continue;
                }
                $metrics[] = MetricValue::fromScalar($key, $value, null);
                continue;
            }

            if (is_array($value) && array_key_exists('value', $value)) {
                $innerVal = $value['value'];
                if (!is_int($innerVal) && !is_float($innerVal) && !is_string($innerVal) && !is_bool($innerVal)) {
                    continue;
                }
                if (is_float($innerVal) && !is_finite($innerVal)) {
                    continue;
                }
                $unit = isset($value['unit']) && is_string($value['unit']) ? trim($value['unit']) : null;
                if ($unit === '') {
                    $unit = null;
                }
                $metrics[] = MetricValue::fromScalar($key, $innerVal, $unit);
            }
        }

        return ['metrics' => $metrics, 'error' => null];
    }

    private function extractIntInRange(mixed $raw, int $min, int $max): ?int
    {
        if (is_int($raw)) {
            return ($raw >= $min && $raw <= $max) ? $raw : null;
        }

        if (is_string($raw) && preg_match('/^[0-9]+$/', trim($raw)) === 1) {
            $intVal = (int) trim($raw);

            return ($intVal >= $min && $intVal <= $max) ? $intVal : null;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $data
     */
    private function synthesizeBodyFromArray(array $data): ?string
    {
        if ($data === []) {
            return null;
        }

        foreach (['message', 'text', 'body', 'description', 'msg'] as $key) {
            if (isset($data[$key]) && is_string($data[$key]) && trim($data[$key]) !== '') {
                return trim($data[$key]);
            }
        }

        $encoded = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : null;
    }

    private function resolveMediaType(ServerRequestInterface $request): ?string
    {
        $header = trim($request->getHeaderLine('Content-Type'));
        if ($header === '') {
            return 'text/plain';
        }

        $mediaType = strtolower(trim(explode(';', $header, 2)[0]));

        return in_array($mediaType, self::ALLOWED_MEDIA_TYPES, true) ? $mediaType : null;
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
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function emptyExtracted(): array
    {
        return [
            'signal' => PingSignalType::Success,
            'subject' => null,
            'bodyText' => null,
            'exitCode' => null,
            'durationMs' => null,
            'metrics' => [],
            'error' => null,
        ];
    }

    /**
     * @return array{signal: PingSignalType, subject: ?string, bodyText: ?string, exitCode: ?int, durationMs: ?int, metrics: list<MetricValue>, error: ?string}
     */
    private function errorExtracted(string $message): array
    {
        return [
            'signal' => PingSignalType::Success,
            'subject' => null,
            'bodyText' => null,
            'exitCode' => null,
            'durationMs' => null,
            'metrics' => [],
            'error' => $message,
        ];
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
