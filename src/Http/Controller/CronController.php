<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\Cron\CronRunnerService;
use App\Application\Service\RateLimiterService;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use JsonException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Zustandsloser HTTP-Controller für den externen Cron-Endpunkt `POST /cron/run` (ADR-03, ADR-11, T5.5).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V11.2.4 / V14.2.1: Authentifizierung ausschließlich über `Authorization: Bearer <token>` mit `hash_equals`
 * - V2.4.1: Brute-Force-Schutz bei wiederholten fehlerhaften Auth-Versuchen (`429 Too Many Requests`)
 * - V4.1.2 / V3.5.4: HTTPS-Zwang (`426`) & Subdomain-Isolation durch vorgeschaltete `HostIsolationMiddleware`
 * - V15.1.3 / V15.2.2: Kompakte JSON-Antwort strikt < 1 KB ohne Stacktraces oder interne Details
 */
final readonly class CronController
{
    private const int AUTH_FAIL_MAX_ATTEMPTS = 20;
    private const int AUTH_FAIL_WINDOW_SECONDS = 300;
    private const int AUTH_FAIL_LOCK_SECONDS = 300;
    private const int MAX_RESPONSE_BYTES = 1024;

    public function __construct(
        private CronRunnerService $cronRunnerService,
        private RateLimiterService $rateLimiter,
        private AuditLogger $auditLogger,
    ) {
    }

    public function run(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $ipAddress = $this->resolveClientIp($request);
        $userAgent = $this->resolveUserAgent($request);
        $bucketKey = 'cron_auth:' . hash('sha256', $ipAddress !== '' ? $ipAddress : 'unknown');

        $preCheck = $this->rateLimiter->check($bucketKey);
        if (!$preCheck->allowed) {
            return $this->jsonResponse(
                $response,
                429,
                ['ok' => false, 'error' => 'Zu viele fehlgeschlagene Anfragen.'],
            )->withHeader('Retry-After', (string) max(1, $preCheck->retryAfterSeconds));
        }

        $authHeader = $request->getHeaderLine('Authorization');
        if (!$this->cronRunnerService->verifyBearerToken($authHeader)) {
            $reason = trim($authHeader) === '' ? 'missing_authorization' : 'invalid_token';

            $this->auditLogger->log(
                eventType: 'cron.auth_failed',
                severity: AuditSeverity::Warning,
                ipAddress: $ipAddress !== '' ? $ipAddress : null,
                targetType: 'cron_endpoint',
                targetId: '/cron/run',
                details: [
                    'reason' => $reason,
                    'user_agent' => $userAgent !== '' ? $userAgent : null,
                ],
            );

            $limitResult = $this->rateLimiter->consume(
                bucketKey: $bucketKey,
                maxAttempts: self::AUTH_FAIL_MAX_ATTEMPTS,
                windowSeconds: self::AUTH_FAIL_WINDOW_SECONDS,
                lockSeconds: self::AUTH_FAIL_LOCK_SECONDS,
            );

            if (!$limitResult->allowed) {
                return $this->jsonResponse(
                    $response,
                    429,
                    ['ok' => false, 'error' => 'Zu viele fehlgeschlagene Anfragen.'],
                )->withHeader('Retry-After', (string) max(1, $limitResult->retryAfterSeconds));
            }

            return $this->jsonResponse(
                $response,
                401,
                ['ok' => false, 'error' => 'Nicht autorisiert.'],
            )->withHeader('WWW-Authenticate', 'Bearer');
        }

        $result = $this->cronRunnerService->run();
        $payload = $result->toCompactPayload();

        return $this->jsonResponse($response, 200, $payload);
    }

    /**
     * @param array<string, bool|int|string> $payload
     */
    private function jsonResponse(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        try {
            $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            $json = '{"ok":false,"error":"Interner Fehler."}';
        }

        // Harte Sicherheitsgrenze gemäß T5.5 (< 1 KB Antwortgröße für cron-job.org)
        if (strlen($json) >= self::MAX_RESPONSE_BYTES) {
            $status = is_string($payload['status'] ?? null) ? $payload['status'] : 'ok';
            $fallback = json_encode(['ok' => true, 'status' => $status], JSON_UNESCAPED_SLASHES);
            $json = is_string($fallback) ? $fallback : '{"ok":true}';
        }

        $response->getBody()->write($json);

        return $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
    }

    private function resolveClientIp(ServerRequestInterface $request): string
    {
        $serverParams = $request->getServerParams();
        $remoteAddr = $serverParams['REMOTE_ADDR'] ?? null;

        return is_string($remoteAddr) ? trim($remoteAddr) : '';
    }

    private function resolveUserAgent(ServerRequestInterface $request): string
    {
        return substr(trim($request->getHeaderLine('User-Agent')), 0, 255);
    }
}
