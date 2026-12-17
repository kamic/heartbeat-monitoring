<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\Auth\AuthResult;
use App\Application\Service\Auth\AuthService;
use App\Application\Service\Auth\PasskeyException;
use App\Application\Service\Auth\PasskeyService;
use App\Application\Service\SessionService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\Middleware\JsonBodyParsingMiddleware;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * JSON-API-Controller für alle WebAuthn-/Passkey-Zeremonien (Registrierung, Discoverable-Login, 2. Faktor, Löschung).
 */
final readonly class PasskeyController
{
    public function __construct(
        private PasskeyService $passkeyService,
        private AuthService $authService,
        private SessionService $sessionService,
        private CookieHelper $cookieHelper,
    ) {
    }

    public function beginRegistration(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        if (!$user->mustSetupMfa() && !$this->sessionService->isRecentlyAuthenticated($session)) {
            return $this->json($response, 403, [
                'error' => 'Erneute Authentifizierung erforderlich.',
                'status' => 403,
            ])->withHeader('X-Reauth-Required', '1');
        }

        try {
            $challenge = $this->passkeyService->beginRegistration($user);
        } catch (PasskeyException $exception) {
            return $this->json($response, 422, ['error' => $exception->getMessage(), 'status' => 422]);
        }

        $response = $response->withAddedHeader(
            'Set-Cookie',
            $this->cookieHelper->buildWebAuthnChallengeCookieHeader(
                $challenge->encryptedChallengeCookie,
                PasskeyService::CHALLENGE_TTL_SECONDS,
            ),
        );

        return $this->rawJson($response, 200, $challenge->optionsJson);
    }

    public function completeRegistration(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        if (!$user->mustSetupMfa() && !$this->sessionService->isRecentlyAuthenticated($session)) {
            return $this->json($response, 403, [
                'error' => 'Erneute Authentifizierung erforderlich.',
                'status' => 403,
            ])->withHeader('X-Reauth-Required', '1');
        }

        $body = $this->parseJsonOrFormBody($request);
        $label = is_string($body['label'] ?? null) ? $body['label'] : '';
        $credentialJson = $this->extractCredentialJson($body);
        $challengeCookie = $this->getCookie($request, $this->cookieHelper->getWebAuthnChallengeCookieName());

        try {
            $result = $this->passkeyService->completeRegistration(
                user: $user,
                currentSession: $session,
                encryptedChallengeCookie: $challengeCookie,
                credentialResponseJson: $credentialJson,
                label: $label,
                ipAddress: $this->getRemoteIp($request),
                userAgent: $request->getHeaderLine('User-Agent'),
            );
        } catch (PasskeyException $exception) {
            $response = $response->withAddedHeader('Set-Cookie', $this->cookieHelper->buildExpiredWebAuthnChallengeCookieHeader());

            return $this->json($response, 422, ['error' => $exception->getMessage(), 'status' => 422]);
        }

        if ($result['session'] !== null) {
            $response = $this->cookieHelper->attachSessionCookie(
                $response,
                $result['session'],
                $this->sessionService->getAbsoluteTimeoutSeconds(),
            );
        } else {
            $response = $response->withAddedHeader('Set-Cookie', $this->cookieHelper->buildExpiredWebAuthnChallengeCookieHeader());
        }

        return $this->json($response, 201, [
            'status' => 'registered',
            'passkey_id' => $result['passkey']->getId(),
            'label' => $result['passkey']->getLabel(),
            'recovery_codes' => $result['recoveryCodes'],
        ]);
    }

    public function beginDiscoverableLogin(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $challenge = $this->passkeyService->beginDiscoverableLogin();

        $response = $response->withAddedHeader(
            'Set-Cookie',
            $this->cookieHelper->buildWebAuthnChallengeCookieHeader(
                $challenge->encryptedChallengeCookie,
                PasskeyService::CHALLENGE_TTL_SECONDS,
            ),
        );

        return $this->rawJson($response, 200, $challenge->optionsJson);
    }

    public function completeDiscoverableLogin(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $body = $this->parseJsonOrFormBody($request);
        $credentialJson = $this->extractCredentialJson($body);
        $challengeCookie = $this->getCookie($request, $this->cookieHelper->getWebAuthnChallengeCookieName());

        $result = $this->passkeyService->completeDiscoverableLogin(
            encryptedChallengeCookie: $challengeCookie,
            credentialResponseJson: $credentialJson,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        return $this->handleAuthAssertionResult($response, $result);
    }

    public function beginSecondFactor(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $pendingCookie = $this->getCookie($request, $this->cookieHelper->getMfaPendingCookieName());
        $user = $this->authService->getPendingMfaUser($pendingCookie);
        if (!$user instanceof User) {
            return $this->json($response, 401, ['error' => 'Anmeldesitzung abgelaufen.', 'status' => 401]);
        }

        try {
            $challenge = $this->passkeyService->beginSecondFactorAuth($user);
        } catch (PasskeyException $exception) {
            return $this->json($response, 422, ['error' => $exception->getMessage(), 'status' => 422]);
        }

        $response = $response->withAddedHeader(
            'Set-Cookie',
            $this->cookieHelper->buildWebAuthnChallengeCookieHeader(
                $challenge->encryptedChallengeCookie,
                PasskeyService::CHALLENGE_TTL_SECONDS,
            ),
        );

        return $this->rawJson($response, 200, $challenge->optionsJson);
    }

    public function completeSecondFactor(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $pendingCookie = $this->getCookie($request, $this->cookieHelper->getMfaPendingCookieName());
        $user = $this->authService->getPendingMfaUser($pendingCookie);
        if (!$user instanceof User) {
            return $this->json($response, 401, ['error' => 'Anmeldesitzung abgelaufen.', 'status' => 401]);
        }

        $body = $this->parseJsonOrFormBody($request);
        $credentialJson = $this->extractCredentialJson($body);
        $challengeCookie = $this->getCookie($request, $this->cookieHelper->getWebAuthnChallengeCookieName());

        $result = $this->passkeyService->completeSecondFactorAuth(
            expectedUser: $user,
            encryptedChallengeCookie: $challengeCookie,
            credentialResponseJson: $credentialJson,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        return $this->handleAuthAssertionResult($response, $result);
    }

    /**
     * @param array<string, string> $args
     */
    public function delete(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $wantsHtml = str_contains(strtolower($request->getHeaderLine('Accept')), 'text/html');

        if (!$user instanceof User) {
            return $wantsHtml
                ? $response->withStatus(302)->withHeader('Location', '/login')
                : $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $rawId = $args['id'] ?? '';
        if (preg_match('/^\d+$/', $rawId) !== 1) {
            return $wantsHtml
                ? $response->withStatus(303)->withHeader('Location', '/account#mfa')
                : $this->json($response, 400, ['error' => 'Ungültige Passkey-ID.', 'status' => 400]);
        }

        try {
            $this->passkeyService->deletePasskey($user, (int) $rawId, $this->getRemoteIp($request));
        } catch (PasskeyException $exception) {
            if ($wantsHtml) {
                return $response->withStatus(303)->withHeader('Location', '/account?notice=passkey_delete_blocked#mfa');
            }

            return $this->json($response, 422, ['error' => $exception->getMessage(), 'status' => 422]);
        }

        if ($wantsHtml) {
            return $response->withStatus(303)->withHeader('Location', '/account?notice=passkey_deleted#mfa');
        }

        return $this->json($response, 200, ['status' => 'deleted', 'passkey_id' => (int) $rawId]);
    }

    private function handleAuthAssertionResult(ResponseInterface $response, AuthResult $result): ResponseInterface
    {
        if ($result->status === AuthResult::STATUS_RATE_LIMITED) {
            return $this->json(
                $response->withHeader('Retry-After', (string) max(1, $result->retryAfterSeconds)),
                429,
                ['error' => $result->errorMessage ?? 'Zu viele Versuche.', 'status' => 429],
            );
        }

        if ($result->status === AuthResult::STATUS_AUTHENTICATED && $result->createdSession !== null) {
            $response = $this->cookieHelper->attachSessionCookie(
                $response,
                $result->createdSession,
                $this->sessionService->getAbsoluteTimeoutSeconds(),
            );

            return $this->json($response, 200, [
                'status' => 'authenticated',
                'factor' => $result->factorUsed,
                'next_url' => '/',
            ]);
        }

        $response = $response->withAddedHeader('Set-Cookie', $this->cookieHelper->buildExpiredWebAuthnChallengeCookieHeader());

        return $this->json($response, 401, [
            'error' => $result->errorMessage ?? 'Passkey-Anmeldung fehlgeschlagen.',
            'status' => 401,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function parseJsonOrFormBody(ServerRequestInterface $request): array
    {
        $parsed = $request->getParsedBody();
        if (is_array($parsed) && $parsed !== []) {
            /** @var array<string, mixed> $parsed */
            return $parsed;
        }

        $stream = $request->getBody();
        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $raw = $stream->read(JsonBodyParsingMiddleware::DEFAULT_MAX_BYTES + 1);
        if (strlen($raw) > JsonBodyParsingMiddleware::DEFAULT_MAX_BYTES) {
            return [];
        }

        if (trim($raw) !== '') {
            /** @var mixed $decoded */
            $decoded = json_decode($raw, true, JsonBodyParsingMiddleware::DEFAULT_MAX_DEPTH);
            if (is_array($decoded)) {
                /** @var array<string, mixed> $decoded */
                return $decoded;
            }
        }

        return [];
    }

    /**
     * @param array<string, mixed> $body
     */
    private function extractCredentialJson(array $body): string
    {
        $credential = $body['credential'] ?? $body;
        if (is_string($credential)) {
            return $credential;
        }

        $encoded = json_encode($credential, JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : '{}';
    }

    private function getCookie(ServerRequestInterface $request, string $cookieName): string
    {
        $cookies = $request->getCookieParams();

        return is_string($cookies[$cookieName] ?? null) ? trim($cookies[$cookieName]) : '';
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

        return $this->rawJson($response, $statusCode, $encoded !== false ? $encoded : '{}');
    }

    private function rawJson(ResponseInterface $response, int $statusCode, string $json): ResponseInterface
    {
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($json);

        return $response;
    }
}
