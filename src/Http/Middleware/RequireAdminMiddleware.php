<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Application\Security\AuthorizationService;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Beschränkt administrative Routen strikt auf aktive Benutzer mit Rolle `Admin` (ASVS V8.2.1 / V16.3.2).
 */
final readonly class RequireAdminMiddleware implements MiddlewareInterface
{
    public function __construct(
        private AuthorizationService $authorizationService,
        private ResponseFactoryInterface $responseFactory,
        private AuditLogger $auditLogger,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$user instanceof User || !$user->isActive()) {
            return $this->respondError($request, 401, 'Authentifizierung erforderlich.');
        }

        if (!$this->authorizationService->isAdmin($user)) {
            $serverParams = $request->getServerParams();
            $ipAddress = is_string($serverParams['REMOTE_ADDR'] ?? null) ? $serverParams['REMOTE_ADDR'] : null;

            $this->auditLogger->log(
                eventType: 'security.authz_denied',
                severity: AuditSeverity::Warning,
                actorUserId: $user->getId(),
                ipAddress: $ipAddress,
                targetType: 'admin_route',
                targetId: $request->getMethod() . ' ' . $request->getUri()->getPath(),
                details: ['reason' => 'admin_required', 'role' => $user->getRole()->value],
            );

            return $this->respondError($request, 403, 'Zugriff verweigert.');
        }

        return $handler->handle($request);
    }

    private function respondError(ServerRequestInterface $request, int $statusCode, string $message): ResponseInterface
    {
        $accept = strtolower($request->getHeaderLine('Accept'));
        if (str_contains($accept, 'application/json') && !str_contains($accept, 'text/html')) {
            $payload = json_encode(['error' => $message, 'status' => $statusCode], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            $response = $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Content-Type', 'application/json; charset=UTF-8');
            $response->getBody()->write($payload !== false ? $payload : '{"error":"Zugriff verweigert.","status":403}');

            return $response;
        }

        $response = $this->responseFactory
            ->createResponse($statusCode)
            ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        $response->getBody()->write($message);

        return $response;
    }
}
