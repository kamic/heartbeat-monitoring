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
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Adapter 2 – Uptime Kuma Push-kompatibler HTTP-Endpunkt (ADR-07, T4.3).
 *
 * Unterstützte Routen (`GET`, `POST`):
 * - `/api/push/{token}?status=up|down&msg=...&ping=...`
 * - Optional `/api/push` mit `Authorization: Bearer <ping_token>` (ASVS V14.2.1)
 *
 * Verhalten & Sicherheit (OWASP ASVS 5.0.0 V1.1.1, V2.2.1, V4.1.1):
 * - `status=up` (Standard bei leerem/fehlendem Parameter) → `Success`, `status=down` → `Fail`
 * - Optionaler numerischer `ping`-Parameter wird als Metrik `ping_ms` (Einheit `ms`) und `duration_ms` gespeichert;
 *   leeres `ping=` (Uptime-Kuma-Standard-URL) wird sauber akzeptiert
 * - Antwortet im Erfolgsfall exakt mit `{"ok":true}` und `Content-Type: application/json; charset=UTF-8`
 * - Falsche Tokens / deaktivierte Endpunkte liefern generisches `404` ohne Info-Leak
 */
final readonly class UptimeKumaHeartbeatAdapter implements HttpHeartbeatAdapterInterface
{
    private const string NON_NEGATIVE_DECIMAL_PATTERN = '/^\+?(?:\d+\.?\d*|\.\d+)$/';
    private const float MAX_PING_MS = 86400000.0; // 24 Stunden Sicherheitsgrenze

    public function __construct(
        private DeviceService $deviceService,
        private HeartbeatIngestionService $ingestionService,
    ) {
    }

    public function getType(): HeartbeatAdapterType
    {
        return HeartbeatAdapterType::UptimeKuma;
    }

    public function getSettingKey(): string
    {
        return SettingsService::KEY_ENDPOINT_UPTIME_KUMA;
    }

    public function getLabel(): string
    {
        return 'Uptime Kuma Push';
    }

    public function getDescription(): string
    {
        return 'Uptime-Kuma-Push-kompatibler Endpunkt (/api/push/{token}?status=up|down&msg=...&ping=...) inkl. ping_ms-Metrik.';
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
        $token = isset($routeArgs['token']) && trim($routeArgs['token']) !== ''
            ? trim($routeArgs['token'])
            : $this->extractBearerToken($request);

        if ($token === null) {
            return $this->json($response, 404, ['ok' => false, 'msg' => 'Not Found']);
        }

        $device = $this->deviceService->findByPingToken($token);
        if (!$device instanceof Device) {
            return $this->json($response, 404, ['ok' => false, 'msg' => 'Not Found']);
        }

        $params = $this->extractParameters($request);

        // 1. `status` validieren (Standard: up)
        $statusParsed = $this->parseStatus($params['status'] ?? null);
        if ($statusParsed === null) {
            return $this->json($response, 400, [
                'ok' => false,
                'msg' => 'Ungültiger status-Parameter (erlaubt: up oder down).',
            ]);
        }

        // 2. Optionales `ping` validieren (leer = nicht gesetzt, sonst Zahl >= 0 in ms)
        $pingParsed = $this->parsePingMs($params['ping'] ?? null);
        if ($pingParsed['invalid']) {
            return $this->json($response, 400, [
                'ok' => false,
                'msg' => 'Ungültiger ping-Wert (erwartet: Zahl >= 0 in ms).',
            ]);
        }

        $metrics = [];
        $durationMs = null;
        if ($pingParsed['value'] !== null) {
            $metrics[] = MetricValue::fromScalar('ping_ms', $pingParsed['value'], 'ms');
            $durationMs = (int) round($pingParsed['value']);
        }

        // 3. Optionale Nachricht (`msg` oder begrenzter POST-Body)
        $rawBody = $this->resolveMessageBody($request, $params['msg'] ?? null);

        $payload = new HeartbeatPayload(
            adapter: HeartbeatAdapterType::UptimeKuma,
            signal: $statusParsed,
            durationMs: $durationMs,
            remoteIp: $this->getRemoteIp($request),
            userAgent: $this->getUserAgent($request),
            httpMethod: strtoupper($request->getMethod()),
            rawBody: $rawBody,
            metrics: $metrics,
            rejectOversizedBody: false,
        );

        try {
            $this->ingestionService->ingest($device, $payload);
        } catch (HeartbeatAdapterDisabledException) {
            return $this->json($response, 404, ['ok' => false, 'msg' => 'Not Found']);
        } catch (HeartbeatRateLimitException $exception) {
            return $this->json($response, 429, ['ok' => false, 'msg' => 'Too Many Requests'])
                ->withHeader('Retry-After', (string) $exception->getRetryAfterSeconds());
        } catch (HeartbeatPayloadTooLargeException) {
            return $this->json($response, 413, ['ok' => false, 'msg' => 'Payload Too Large']);
        } catch (HeartbeatValidationException) {
            return $this->json($response, 400, ['ok' => false, 'msg' => 'Bad Request']);
        }

        return $this->json($response, 200, ['ok' => true]);
    }

    /**
     * Liest Query-Parameter (primär) sowie optionale Form-/JSON-POST-Felder aus.
     *
     * @return array<string, mixed>
     */
    private function extractParameters(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        /** @var array<string, mixed> $params */
        $params = [];

        if (strtoupper($request->getMethod()) === 'POST') {
            $parsedBody = $request->getParsedBody();
            if (is_array($parsedBody)) {
                foreach (['status', 'msg', 'ping'] as $key) {
                    if (array_key_exists($key, $parsedBody)) {
                        $params[$key] = $parsedBody[$key];
                    }
                }
            } else {
                $contentType = strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'), 2)[0]));
                if ($contentType === 'application/json') {
                    $bodyRead = $this->ingestionService->readBoundedBody($request->getBody(), rejectIfExceeded: false);
                    if (!$bodyRead['truncated'] && trim($bodyRead['body']) !== '') {
                        /** @var mixed $decoded */
                        $decoded = json_decode($bodyRead['body'], true);
                        if (is_array($decoded)) {
                            foreach (['status', 'msg', 'ping'] as $key) {
                                if (array_key_exists($key, $decoded)) {
                                    $params[$key] = $decoded[$key];
                                }
                            }
                        }
                    }
                }
            }
        }

        // Query-Parameter haben Vorrang (Standard-Uptime-Kuma-Protokoll)
        foreach (['status', 'msg', 'ping'] as $key) {
            if (array_key_exists($key, $query)) {
                $params[$key] = $query[$key];
            }
        }

        return $params;
    }

    private function parseStatus(mixed $raw): ?PingSignalType
    {
        if ($raw === null) {
            return PingSignalType::Success;
        }

        if (!is_string($raw)) {
            return null;
        }

        $normalized = strtolower(trim($raw));
        if ($normalized === '' || $normalized === 'up') {
            return PingSignalType::Success;
        }

        if ($normalized === 'down') {
            return PingSignalType::Fail;
        }

        return null;
    }

    /**
     * @return array{value: ?float, invalid: bool}
     */
    private function parsePingMs(mixed $raw): array
    {
        if ($raw === null) {
            return ['value' => null, 'invalid' => false];
        }

        if (is_int($raw) || is_float($raw)) {
            $val = (float) $raw;
            if (!is_finite($val) || $val < 0.0 || $val > self::MAX_PING_MS) {
                return ['value' => null, 'invalid' => true];
            }

            return ['value' => $val === 0.0 ? 0.0 : $val, 'invalid' => false];
        }

        if (!is_string($raw)) {
            return ['value' => null, 'invalid' => true];
        }

        $trimmed = trim($raw);
        if ($trimmed === '') {
            // Uptime Kuma sendet standardmäßig `?status=up&msg=OK&ping=` mit leerem `ping`
            return ['value' => null, 'invalid' => false];
        }

        if (preg_match(self::NON_NEGATIVE_DECIMAL_PATTERN, $trimmed) !== 1) {
            return ['value' => null, 'invalid' => true];
        }

        $floatVal = (float) $trimmed;
        if (!is_finite($floatVal) || $floatVal < 0.0 || $floatVal > self::MAX_PING_MS) {
            return ['value' => null, 'invalid' => true];
        }

        return ['value' => $floatVal === 0.0 ? 0.0 : $floatVal, 'invalid' => false];
    }

    private function resolveMessageBody(ServerRequestInterface $request, mixed $msgParam): ?string
    {
        if (is_string($msgParam)) {
            $trimmed = trim($msgParam);
            if ($trimmed !== '') {
                return $trimmed;
            }
        }

        if (strtoupper($request->getMethod()) === 'POST') {
            $bodyRead = $this->ingestionService->readBoundedBody($request->getBody(), rejectIfExceeded: false);
            $trimmed = trim($bodyRead['body']);
            if ($trimmed !== '') {
                return $trimmed;
            }
        }

        return null;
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
