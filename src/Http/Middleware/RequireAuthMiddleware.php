<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Erzwingt eine gültige, aktive Benutzersitzung (ADR-04: strikt privates Dashboard)
 * sowie das verpflichtende Erst-MFA-Onboarding (ADR-05).
 */
final readonly class RequireAuthMiddleware implements MiddlewareInterface
{
    /**
     * Routen-Präfixe, die auch während zwingendem Erst-MFA-Onboarding erreichbar bleiben.
     *
     * @var list<string>
     */
    private const array MFA_ONBOARDING_ALLOWED_PREFIXES = [
        '/mfa/setup',
        '/passkeys/register',
        '/logout',
    ];

    public function __construct(
        private ResponseFactoryInterface $responseFactory,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);

        if (!$user instanceof User || !$session instanceof UserSession || !$user->isActive()) {
            return $this->respondUnauthenticated($request);
        }

        // ADR-05: Benutzer ohne abgeschlossenes MFA-Onboarding auf /mfa/setup zwingen.
        if ($user->mustSetupMfa() && !$this->isAllowedDuringMfaOnboarding($request->getUri()->getPath())) {
            if ($this->wantsJson($request)) {
                return $this->jsonResponse(403, 'MFA-Einrichtung erforderlich.');
            }

            return $this->responseFactory
                ->createResponse(302)
                ->withHeader('Location', '/mfa/setup');
        }

        return $handler->handle($request);
    }

    private function respondUnauthenticated(ServerRequestInterface $request): ResponseInterface
    {
        if ($this->wantsJson($request) || strtoupper($request->getMethod()) !== 'GET') {
            return $this->jsonResponse(401, 'Authentifizierung erforderlich.');
        }

        return $this->responseFactory
            ->createResponse(302)
            ->withHeader('Location', '/login');
    }

    private function isAllowedDuringMfaOnboarding(string $path): bool
    {
        foreach (self::MFA_ONBOARDING_ALLOWED_PREFIXES as $prefix) {
            if ($path === $prefix || str_starts_with($path, $prefix . '/')) {
                return true;
            }
        }

        return false;
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function jsonResponse(int $statusCode, string $message): ResponseInterface
    {
        $payload = json_encode(['error' => $message, 'status' => $statusCode], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $this->responseFactory
            ->createResponse($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($payload !== false ? $payload : '{"error":"Nicht autorisiert.","status":401}');

        return $response;
    }
}
