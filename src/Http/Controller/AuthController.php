<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Auth\AuthResult;
use App\Application\Service\Auth\AuthService;
use App\Application\Service\SessionService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für Login, TOTP-/Recovery-MFA-Verifikation, zwingendes MFA-Onboarding und Logout (T2.4).
 */
final readonly class AuthController
{
    public function __construct(
        private AuthService $authService,
        private AuthorizationService $authorizationService,
        private SessionService $sessionService,
        private CookieHelper $cookieHelper,
        private TwigEnvironment $twig,
    ) {
    }

    public function showLogin(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if ($user instanceof User && $user->isActive()) {
            return $response
                ->withStatus(302)
                ->withHeader('Location', $user->mustSetupMfa() ? '/mfa/setup' : '/');
        }

        $html = $this->twig->render('auth/login.html.twig', [
            'csrf_token' => $this->getCsrfToken($request),
            'error' => null,
            'identifier' => '',
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function login(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $input = $this->extractBodyFields($request, ['identifier', 'password']);
        $identifier = is_string($input['identifier'] ?? null) ? $input['identifier'] : '';
        $password = is_string($input['password'] ?? null) ? $input['password'] : '';

        $result = $this->authService->attemptPasswordLogin(
            identifier: $identifier,
            password: $password,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        if ($result->status === AuthResult::STATUS_RATE_LIMITED) {
            return $this->respondError(
                $request,
                $response,
                429,
                $result->errorMessage ?? 'Zu viele Anmeldeversuche.',
                'auth/login.html.twig',
                ['identifier' => trim($identifier)],
                ['Retry-After' => (string) max(1, $result->retryAfterSeconds)],
            );
        }

        if ($result->status === AuthResult::STATUS_MFA_REQUIRED && $result->pendingMfaToken !== null) {
            $response = $response->withAddedHeader(
                'Set-Cookie',
                $this->cookieHelper->buildMfaPendingCookieHeader($result->pendingMfaToken, AuthService::PENDING_MFA_TTL_SECONDS),
            );

            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 200, [
                    'status' => 'mfa_required',
                    'next_url' => '/login/mfa',
                ]);
            }

            return $response->withStatus(302)->withHeader('Location', '/login/mfa');
        }

        if ($result->status === AuthResult::STATUS_MFA_ONBOARDING_REQUIRED && $result->createdSession !== null) {
            $response = $this->cookieHelper->attachSessionCookie(
                $response,
                $result->createdSession,
                $this->sessionService->getAbsoluteTimeoutSeconds(),
            );

            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 200, [
                    'status' => 'mfa_onboarding_required',
                    'next_url' => '/mfa/setup',
                ]);
            }

            return $response->withStatus(302)->withHeader('Location', '/mfa/setup');
        }

        return $this->respondError(
            $request,
            $response,
            401,
            $result->errorMessage ?? 'Ungültige Anmeldedaten.',
            'auth/login.html.twig',
            ['identifier' => trim($identifier)],
        );
    }

    public function showMfaVerify(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $pendingToken = $this->getCookieValue($request, $this->cookieHelper->getMfaPendingCookieName());
        if ($pendingToken === '' || !$this->authService->hasValidPendingMfaToken($pendingToken)) {
            return $response
                ->withStatus(302)
                ->withHeader('Location', '/login')
                ->withAddedHeader('Set-Cookie', $this->cookieHelper->buildExpiredMfaPendingCookieHeader());
        }

        $html = $this->twig->render('auth/mfa_verify.html.twig', [
            'csrf_token' => $this->getCsrfToken($request),
            'error' => null,
            'recovery_open' => false,
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function verifyMfa(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $pendingToken = $this->getCookieValue($request, $this->cookieHelper->getMfaPendingCookieName());
        $input = $this->extractBodyFields($request, ['totp', 'recovery_code', 'code']);
        $totpInput = is_string($input['totp'] ?? null) ? $input['totp'] : '';
        $recoveryInput = is_string($input['recovery_code'] ?? null) ? $input['recovery_code'] : '';
        $legacyCodeInput = is_string($input['code'] ?? null) ? $input['code'] : '';
        $recoverySubmitted = trim($recoveryInput) !== '';
        $code = match (true) {
            trim($totpInput) !== '' => $totpInput,
            $recoverySubmitted => $recoveryInput,
            default => $legacyCodeInput,
        };

        $result = $this->authService->verifyMfaLogin(
            pendingMfaToken: $pendingToken,
            code: $code,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        if ($result->status === AuthResult::STATUS_RATE_LIMITED) {
            return $this->respondError(
                $request,
                $response,
                429,
                $result->errorMessage ?? 'Zu viele MFA-Versuche.',
                'auth/mfa_verify.html.twig',
                ['recovery_open' => $recoverySubmitted],
                ['Retry-After' => (string) max(1, $result->retryAfterSeconds)],
            );
        }

        if ($result->status === AuthResult::STATUS_PENDING_EXPIRED) {
            $response = $response->withAddedHeader('Set-Cookie', $this->cookieHelper->buildExpiredMfaPendingCookieHeader());
            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 401, [
                    'error' => $result->errorMessage ?? 'Anmeldesitzung abgelaufen.',
                    'status' => 401,
                ]);
            }

            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        if ($result->status === AuthResult::STATUS_AUTHENTICATED && $result->createdSession !== null) {
            $response = $this->cookieHelper->attachSessionCookie(
                $response,
                $result->createdSession,
                $this->sessionService->getAbsoluteTimeoutSeconds(),
            );

            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 200, [
                    'status' => 'authenticated',
                    'factor' => $result->factorUsed,
                    'next_url' => '/',
                ]);
            }

            return $response->withStatus(302)->withHeader('Location', '/');
        }

        return $this->respondError(
            $request,
            $response,
            401,
            $result->errorMessage ?? 'Ungültiger oder bereits verwendeter Bestätigungscode.',
            'auth/mfa_verify.html.twig',
            ['recovery_open' => $recoverySubmitted],
        );
    }

    public function showMfaSetup(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);

        if (!$user instanceof User || !$session instanceof UserSession) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        if (!$user->mustSetupMfa() && !$this->sessionService->isRecentlyAuthenticated($session)) {
            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 403, [
                    'error' => 'Erneute Authentifizierung erforderlich.',
                    'status' => 403,
                ])->withHeader('X-Reauth-Required', '1');
            }

            return $response
                ->withStatus(302)
                ->withHeader('Location', '/reauth?return=' . rawurlencode('/mfa/setup'))
                ->withHeader('X-Reauth-Required', '1');
        }

        $setupData = $this->authService->beginTotpSetup($user, $session);
        $response = $response->withAddedHeader(
            'Set-Cookie',
            $this->cookieHelper->buildTotpSetupCookieHeader($setupData['setupCookieValue'], AuthService::TOTP_SETUP_TTL_SECONDS),
        );

        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, 200, [
                'secret' => $setupData['provisioning']->secret,
                'provisioning_uri' => $setupData['provisioning']->provisioningUri,
                'qr_code_data_uri' => $setupData['provisioning']->qrCodeDataUri,
            ]);
        }

        $html = $this->twig->render('auth/mfa_setup.html.twig', [
            'csrf_token' => $this->getCsrfToken($request),
            'secret' => $setupData['provisioning']->secret,
            'qr_code_data_uri' => $setupData['provisioning']->qrCodeDataUri,
            'error' => null,
            'is_onboarding' => $user->mustSetupMfa(),
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function completeTotpSetup(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);

        if (!$user instanceof User || !$session instanceof UserSession) {
            return $response->withStatus(401);
        }

        if (!$user->mustSetupMfa() && !$this->sessionService->isRecentlyAuthenticated($session)) {
            return $this->jsonResponse($response, 403, [
                'error' => 'Erneute Authentifizierung erforderlich.',
                'status' => 403,
            ])->withHeader('X-Reauth-Required', '1');
        }

        $setupCookie = $this->getCookieValue($request, $this->cookieHelper->getTotpSetupCookieName());
        $input = $this->extractBodyFields($request, ['totp', 'code']);
        $code = is_string($input['totp'] ?? null) && trim($input['totp']) !== ''
            ? $input['totp']
            : (is_string($input['code'] ?? null) ? $input['code'] : '');

        $completed = $this->authService->completeTotpSetup(
            user: $user,
            currentSession: $session,
            setupCookieValue: $setupCookie,
            verificationCode: $code,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        if ($completed === null) {
            return $this->respondError(
                $request,
                $response,
                422,
                'Der eingegebene 6-stellige TOTP-Code ist ungültig oder die Einrichtungszeit ist abgelaufen.',
                'auth/mfa_setup.html.twig',
                [
                    'secret' => '',
                    'qr_code_data_uri' => '',
                    'is_onboarding' => $user->mustSetupMfa(),
                ],
            );
        }

        $response = $this->cookieHelper->attachSessionCookie(
            $response,
            $completed['session'],
            $this->sessionService->getAbsoluteTimeoutSeconds(),
        );

        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, 200, [
                'status' => 'totp_enabled',
                'recovery_codes' => $completed['recoveryCodes'],
            ]);
        }

        $html = $this->twig->render('auth/mfa_recovery_codes.html.twig', [
            'recovery_codes' => $completed['recoveryCodes'],
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function logout(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);

        if ($session instanceof UserSession) {
            $this->sessionService->revokeSession(
                $session,
                $user instanceof User ? $user->getId() : null,
                $this->getRemoteIp($request),
                'logout',
            );
        }

        $response = $this->cookieHelper->attachLogoutHeaders($response);

        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, 200, ['status' => 'logged_out']);
        }

        return $response->withStatus(302)->withHeader('Location', '/login');
    }

    public function showReauth(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$user instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        $query = $request->getQueryParams();
        $returnPath = $this->sanitizeRelativeReturnPath(is_string($query['return'] ?? null) ? $query['return'] : '/');

        $html = $this->twig->render('auth/reauth.html.twig', [
            'csrf_token' => $this->getCsrfToken($request),
            'error' => null,
            'return_path' => $returnPath,
            'totp_enabled' => $user->isTotpEnabled(),
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function reauth(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $response->withStatus(401);
        }

        $input = $this->extractBodyFields($request, ['password', 'totp', 'code', 'return']);
        $password = is_string($input['password'] ?? null) ? $input['password'] : '';
        $code = is_string($input['totp'] ?? null) && trim($input['totp']) !== ''
            ? $input['totp']
            : (is_string($input['code'] ?? null) ? $input['code'] : null);
        $returnPath = $this->sanitizeRelativeReturnPath(is_string($input['return'] ?? null) ? $input['return'] : '/');

        $result = $this->authService->reauthenticate(
            user: $user,
            currentSession: $session,
            password: $password,
            totpCode: $code,
            ipAddress: $this->getRemoteIp($request),
            userAgent: $request->getHeaderLine('User-Agent'),
        );

        if ($result->status === AuthResult::STATUS_RATE_LIMITED) {
            return $this->respondError(
                $request,
                $response,
                429,
                $result->errorMessage ?? 'Zu viele Versuche.',
                'auth/reauth.html.twig',
                ['return_path' => $returnPath, 'totp_enabled' => $user->isTotpEnabled()],
                ['Retry-After' => (string) max(1, $result->retryAfterSeconds)],
            );
        }

        if ($result->status === AuthResult::STATUS_AUTHENTICATED && $result->createdSession !== null) {
            $response = $this->cookieHelper->attachSessionCookie(
                $response,
                $result->createdSession,
                $this->sessionService->getAbsoluteTimeoutSeconds(),
            );

            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 200, [
                    'status' => 'reauthenticated',
                    'return_path' => $returnPath,
                ]);
            }

            return $response->withStatus(302)->withHeader('Location', $returnPath);
        }

        return $this->respondError(
            $request,
            $response,
            401,
            $result->errorMessage ?? 'Erneute Authentifizierung fehlgeschlagen.',
            'auth/reauth.html.twig',
            ['return_path' => $returnPath, 'totp_enabled' => $user->isTotpEnabled()],
        );
    }

    private function sanitizeRelativeReturnPath(string $path): string
    {
        if (preg_match('#^/(?!/)[A-Za-z0-9/_\-.]*$#', $path) === 1) {
            return $path;
        }

        return '/';
    }

    /**
     * @param list<string> $allowedFields
     *
     * @return array<string, mixed>
     */
    private function extractBodyFields(ServerRequestInterface $request, array $allowedFields): array
    {
        $rawBody = $request->getParsedBody();
        /** @var array<string, mixed> $bodyArray */
        $bodyArray = is_array($rawBody) ? $rawBody : [];

        return $this->authorizationService->filterAllowedInputFields($bodyArray, $allowedFields);
    }

    private function getCookieValue(ServerRequestInterface $request, string $cookieName): string
    {
        $cookies = $request->getCookieParams();

        return is_string($cookies[$cookieName] ?? null) ? trim($cookies[$cookieName]) : '';
    }

    private function getCsrfToken(ServerRequestInterface $request): string
    {
        $token = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        return is_string($token) ? $token : '';
    }

    private function getRemoteIp(ServerRequestInterface $request): string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : '127.0.0.1';
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    /**
     * @param array<string, mixed> $templateContext
     * @param array<string, string> $extraHeaders
     */
    private function respondError(
        ServerRequestInterface $request,
        ResponseInterface $response,
        int $statusCode,
        string $errorMessage,
        string $template,
        array $templateContext = [],
        array $extraHeaders = [],
    ): ResponseInterface {
        foreach ($extraHeaders as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, $statusCode, [
                'error' => $errorMessage,
                'status' => $statusCode,
            ]);
        }

        $html = $this->twig->render($template, array_merge([
            'csrf_token' => $this->getCsrfToken($request),
            'error' => $errorMessage,
        ], $templateContext));

        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function jsonResponse(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($json !== false ? $json : '{}');

        return $response;
    }
}
