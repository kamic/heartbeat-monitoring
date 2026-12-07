<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Application\Service\SessionService;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\HostPolicy;
use App\Http\HostZone;
use App\Infrastructure\Crypto\TokenGenerator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Lädt und validiert die DB-gestützte Benutzersitzung auf der UI-Subdomain (ASVS V3.3 / V7.2–V7.4).
 *
 * Auf der Ping-/Cron-Subdomain wird diese Middleware bewusst übersprungen, damit dort
 * niemals Session-Cookies gelesen oder gesetzt werden (ADR-03).
 */
final readonly class SessionMiddleware implements MiddlewareInterface
{
    public const string ATTRIBUTE_SESSION = 'app.session';
    public const string ATTRIBUTE_USER = 'app.user';
    public const string ATTRIBUTE_CSRF_TOKEN = 'app.csrf_token';

    public function __construct(
        private HostPolicy $hostPolicy,
        private CookieHelper $cookieHelper,
        private SessionService $sessionService,
        private TokenGenerator $tokenGenerator,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($this->hostPolicy->resolveZone($request) !== HostZone::Ui) {
            return $handler->handle($request);
        }

        $cookies = $request->getCookieParams();
        $sessionCookieName = $this->cookieHelper->getSessionCookieName();
        $rawSessionToken = is_string($cookies[$sessionCookieName] ?? null)
            ? trim($cookies[$sessionCookieName])
            : '';

        $authenticatedSession = null;
        $clearStaleSessionCookie = false;

        if ($rawSessionToken !== '') {
            $authenticatedSession = $this->sessionService->validateSession($rawSessionToken);
            if (!$authenticatedSession instanceof UserSession) {
                $clearStaleSessionCookie = true;
            }
        }

        $newPreLoginCsrfToken = null;

        if ($authenticatedSession instanceof UserSession) {
            $request = $request
                ->withAttribute(self::ATTRIBUTE_SESSION, $authenticatedSession)
                ->withAttribute(self::ATTRIBUTE_USER, $authenticatedSession->getUser())
                ->withAttribute(self::ATTRIBUTE_CSRF_TOKEN, $authenticatedSession->getCsrfToken());
        } else {
            $preLoginCookieName = $this->cookieHelper->getPreLoginCsrfCookieName();
            $existingPreLoginCsrf = is_string($cookies[$preLoginCookieName] ?? null)
                ? trim($cookies[$preLoginCookieName])
                : '';

            if (preg_match('/^[0-9a-f]{64}$/', $existingPreLoginCsrf) === 1) {
                $csrfToken = $existingPreLoginCsrf;
            } else {
                $csrfToken = $this->tokenGenerator->generateHexToken(32);
                $newPreLoginCsrfToken = $csrfToken;
            }

            $request = $request->withAttribute(self::ATTRIBUTE_CSRF_TOKEN, $csrfToken);
        }

        $response = $handler->handle($request);

        $controllerSetSessionCookie = $this->responseSetsCookie($response, $sessionCookieName);

        if ($clearStaleSessionCookie && !$controllerSetSessionCookie) {
            $response = $response->withAddedHeader(
                'Set-Cookie',
                $this->cookieHelper->buildExpiredSessionCookieHeader(),
            );
        }

        if ($newPreLoginCsrfToken !== null && !$controllerSetSessionCookie) {
            $response = $response->withAddedHeader(
                'Set-Cookie',
                $this->cookieHelper->buildPreLoginCsrfCookieHeader($newPreLoginCsrfToken),
            );
        }

        return $response;
    }

    private function responseSetsCookie(ResponseInterface $response, string $cookieName): bool
    {
        foreach ($response->getHeader('Set-Cookie') as $headerLine) {
            if (str_starts_with($headerLine, $cookieName . '=')) {
                return true;
            }
        }

        return false;
    }
}
