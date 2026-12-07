<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Application\Service\SessionService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Erzwingt eine frische Authentifizierung (< 10 Minuten) für sensible Aktionen (OWASP ASVS V7.5.1).
 *
 * Geschützte Aktionen: Passwort-, E-Mail-, TOTP-, Passkey-, Recovery-Code-Änderungen & Backup-Restore.
 * - Bei GET-Browser-Anfragen ohne frische Re-Auth: 302-Redirect auf `/reauth?return=<relativer-pfad>`
 * - Bei POST/PUT/DELETE oder JSON-Anfragen ohne frische Re-Auth: HTTP 403 mit Header `X-Reauth-Required: 1`
 */
final readonly class RequireRecentAuthMiddleware implements MiddlewareInterface
{
    public function __construct(
        private SessionService $sessionService,
        private ResponseFactoryInterface $responseFactory,
        private AuditLogger $auditLogger,
        private int $maxAgeSeconds = SessionService::DEFAULT_RECENT_AUTH_SECONDS,
        private ?DateTimeImmutable $fixedNow = null,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);

        if (!$user instanceof User || !$session instanceof UserSession || !$user->isActive()) {
            return $this->respondForbidden($request, 401, 'Authentifizierung erforderlich.');
        }

        if ($this->sessionService->isRecentlyAuthenticated($session, $this->maxAgeSeconds, $this->fixedNow)) {
            return $handler->handle($request);
        }

        $serverParams = $request->getServerParams();
        $ipAddress = is_string($serverParams['REMOTE_ADDR'] ?? null) ? $serverParams['REMOTE_ADDR'] : null;

        $this->auditLogger->log(
            eventType: 'security.reauth_required',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'http_request',
            targetId: $request->getMethod() . ' ' . $request->getUri()->getPath(),
            details: ['max_age_seconds' => $this->maxAgeSeconds],
        );

        $accept = strtolower($request->getHeaderLine('Accept'));
        $wantsJson = str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');

        if (strtoupper($request->getMethod()) === 'GET' && !$wantsJson) {
            $safeReturn = $this->sanitizeRelativeReturnPath($request->getUri()->getPath());

            return $this->responseFactory
                ->createResponse(302)
                ->withHeader('Location', '/reauth?return=' . rawurlencode($safeReturn))
                ->withHeader('X-Reauth-Required', '1');
        }

        return $this->respondForbidden($request, 403, 'Erneute Authentifizierung erforderlich.')
            ->withHeader('X-Reauth-Required', '1');
    }

    private function sanitizeRelativeReturnPath(string $path): string
    {
        // Nur streng relative Pfade zulassen (Schutz vor Open Redirect via //evil.com).
        if (preg_match('#^/(?!/)[A-Za-z0-9/_\-.]*$#', $path) === 1) {
            return $path;
        }

        return '/';
    }

    private function respondForbidden(ServerRequestInterface $request, int $statusCode, string $message): ResponseInterface
    {
        $accept = strtolower($request->getHeaderLine('Accept'));
        if (str_contains($accept, 'application/json') && !str_contains($accept, 'text/html')) {
            $payload = json_encode([
                'error' => $message,
                'status' => $statusCode,
                'reauth_required' => $statusCode === 403,
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

            $response = $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Content-Type', 'application/json; charset=UTF-8');
            $response->getBody()->write($payload !== false ? $payload : '{"error":"Erneute Authentifizierung erforderlich.","status":403}');

            return $response;
        }

        $response = $this->responseFactory
            ->createResponse($statusCode)
            ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        $response->getBody()->write($message);

        return $response;
    }
}
