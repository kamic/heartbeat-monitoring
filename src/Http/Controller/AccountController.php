<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountPageViewBuilder;
use App\Application\Service\Account\AccountService;
use App\Application\Service\Account\AccountValidationException;
use App\Application\Service\SessionService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für die Konto-Selbstverwaltung (Profil, Passwort, E-Mail, 2FA/Passkeys,
 * eigene Sessions, Ruhezeiten & Alarmkanäle, T2.6 + HTML-UI in T6.5).
 */
final readonly class AccountController
{
    public function __construct(
        private AccountService $accountService,
        private AccountPageViewBuilder $viewBuilder,
        private AuthorizationService $authorizationService,
        private SessionService $sessionService,
        private CookieHelper $cookieHelper,
        private TwigEnvironment $twig,
    ) {
    }

    public function show(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'user' => [
                    'id' => $user->getId(),
                    'username' => $user->getUsername(),
                    'email' => $user->getEmail(),
                    'role' => $user->getRole()->value,
                    'totp_enabled' => $user->isTotpEnabled(),
                    'quiet_hours_enabled' => $user->isQuietHoursEnabled(),
                    'quiet_hours_start' => $user->getQuietHoursStart(),
                    'quiet_hours_end' => $user->getQuietHoursEnd(),
                    'quiet_hours_tz' => $user->getQuietHoursTz(),
                    'daily_digest_enabled' => $user->isDailyDigestEnabled(),
                ],
                'sessions' => $this->accountService->listOwnActiveSessions($user, $session),
            ]);
        }

        $context = $this->viewBuilder->build(
            user: $user,
            session: $session,
            csrfToken: $this->getCsrfToken($request),
            flashMessages: $this->buildFlashFromQuery($request),
        );

        return $this->html($response, 200, 'account/index.html.twig', $context);
    }

    public function listSessions(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        if ($this->wantsHtml($request)) {
            return $response->withStatus(302)->withHeader('Location', '/account#sessions');
        }

        return $this->json($response, 200, [
            'sessions' => $this->accountService->listOwnActiveSessions($user, $session),
        ]);
    }

    public function changePassword(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, [
            'current_password',
            'new_password',
            'new_password_confirm',
            'revoke_other_sessions',
        ]);

        $currentPassword = is_string($input['current_password'] ?? null) ? $input['current_password'] : '';
        $newPassword = is_string($input['new_password'] ?? null) ? $input['new_password'] : '';
        $newPasswordConfirm = is_string($input['new_password_confirm'] ?? null) ? $input['new_password_confirm'] : '';
        $revokeOthers = $this->toBool($input['revoke_other_sessions'] ?? false);

        try {
            $result = $this->accountService->changePassword(
                user: $user,
                currentSession: $session,
                currentPassword: $currentPassword,
                newPassword: $newPassword,
                newPasswordConfirm: $newPasswordConfirm,
                revokeOtherSessions: $revokeOthers,
                ipAddress: $this->getRemoteIp($request),
                userAgent: $request->getHeaderLine('User-Agent'),
            );
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Passwortänderung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $context = $this->viewBuilder->build(
                user: $user,
                session: $session,
                csrfToken: $this->getCsrfToken($request),
                formErrors: $exception->getErrors(),
                errorSection: 'password',
            );

            return $this->html($response, 422, 'account/index.html.twig', $context);
        }

        $response = $this->cookieHelper->attachSessionCookie(
            $response,
            $result['session'],
            $this->sessionService->getAbsoluteTimeoutSeconds(),
        );

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'password_changed',
                'revoked_other_sessions' => $result['revoked_other_sessions'],
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=password_changed#security');
    }

    public function changeEmail(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, ['email']);
        $newEmail = is_string($input['email'] ?? null) ? $input['email'] : '';

        try {
            $this->accountService->changeEmail($user, $session, $newEmail, $this->getRemoteIp($request));
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'E-Mail-Änderung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $context = $this->viewBuilder->build(
                user: $user,
                session: $session,
                csrfToken: $this->getCsrfToken($request),
                formErrors: $exception->getErrors(),
                errorSection: 'email',
            );

            return $this->html($response, 422, 'account/index.html.twig', $context);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'email_changed', 'email' => $user->getEmail()]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=email_changed#profile');
    }

    /**
     * @param array<string, string> $args
     */
    public function revokeSession(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $sessionIdHash = $args['id'] ?? '';
        if (preg_match('/^[0-9a-f]{64}$/', $sessionIdHash) !== 1) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Session-ID.', 'status' => 400])
                : $response->withStatus(303)->withHeader('Location', '/account#sessions');
        }

        $revoked = $this->accountService->revokeOwnSession($user, $session, $sessionIdHash, $this->getRemoteIp($request));

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => $revoked ? 'revoked' : 'not_found']);
        }

        if (hash_equals($session->getId(), $sessionIdHash)) {
            return $response->withStatus(303)->withHeader('Location', '/login');
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=session_revoked#sessions');
    }

    public function revokeOtherSessions(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $count = $this->accountService->revokeAllOtherOwnSessions($user, $session, $this->getRemoteIp($request));

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'revoked_others', 'revoked_count' => $count]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=other_sessions_revoked#sessions');
    }

    public function updateNotifications(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, [
            'quiet_hours_enabled',
            'quiet_hours_start',
            'quiet_hours_end',
            'timezone',
            'daily_digest_enabled',
        ]);

        $quietEnabled = $this->toBool($input['quiet_hours_enabled'] ?? false);
        $quietStart = is_string($input['quiet_hours_start'] ?? null) ? $input['quiet_hours_start'] : null;
        $quietEnd = is_string($input['quiet_hours_end'] ?? null) ? $input['quiet_hours_end'] : null;
        $timezone = is_string($input['timezone'] ?? null) ? $input['timezone'] : $user->getQuietHoursTz();
        $dailyDigest = $this->toBool($input['daily_digest_enabled'] ?? false);

        try {
            $this->accountService->updateNotificationPreferences(
                user: $user,
                quietHoursEnabled: $quietEnabled,
                quietStart: $quietStart,
                quietEnd: $quietEnd,
                timezone: $timezone,
                dailyDigestEnabled: $dailyDigest,
            );
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Benachrichtigungseinstellungen ungültig.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $context = $this->viewBuilder->build(
                user: $user,
                session: $session,
                csrfToken: $this->getCsrfToken($request),
                formErrors: $exception->getErrors(),
                errorSection: 'preferences',
            );

            return $this->html($response, 422, 'account/index.html.twig', $context);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'preferences_updated',
                'quiet_hours_enabled' => $user->isQuietHoursEnabled(),
                'quiet_hours_start' => $user->getQuietHoursStart(),
                'quiet_hours_end' => $user->getQuietHoursEnd(),
                'timezone' => $user->getQuietHoursTz(),
                'daily_digest_enabled' => $user->isDailyDigestEnabled(),
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=preferences_updated#preferences');
    }

    public function disableTotp(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, ['revoke_other_sessions']);
        $revokeOthers = $this->toBool($input['revoke_other_sessions'] ?? false);

        try {
            $revokedCount = $this->accountService->disableTotp(
                user: $user,
                currentSession: $session,
                revokeOtherSessions: $revokeOthers,
                ipAddress: $this->getRemoteIp($request),
            );
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'TOTP konnte nicht deaktiviert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $context = $this->viewBuilder->build(
                user: $user,
                session: $session,
                csrfToken: $this->getCsrfToken($request),
                formErrors: $exception->getErrors(),
                errorSection: 'mfa',
            );

            return $this->html($response, 422, 'account/index.html.twig', $context);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'totp_disabled',
                'revoked_other_sessions' => $revokedCount,
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=totp_disabled#mfa');
    }

    /**
     * @return list<array{type: string, message: string}>
     */
    private function buildFlashFromQuery(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        $notice = is_string($query['notice'] ?? null) ? trim($query['notice']) : '';

        return match ($notice) {
            'password_changed' => [['type' => 'success', 'message' => 'Dein Passwort wurde erfolgreich geändert.']],
            'email_changed' => [['type' => 'success', 'message' => 'Deine E-Mail-Adresse wurde aktualisiert.']],
            'preferences_updated' => [['type' => 'success', 'message' => 'Ruhezeiten und Tagesbericht-Einstellungen wurden gespeichert.']],
            'totp_disabled' => [['type' => 'warning', 'message' => 'TOTP wurde deaktiviert. Dein Konto bleibt durch deine Passkeys geschützt.']],
            'session_revoked' => [['type' => 'success', 'message' => 'Die ausgewählte Sitzung wurde beendet.']],
            'other_sessions_revoked' => [['type' => 'success', 'message' => 'Alle anderen aktiven Sitzungen wurden beendet.']],
            'passkey_deleted' => [['type' => 'success', 'message' => 'Der Passkey wurde erfolgreich entfernt.']],
            'passkey_delete_blocked' => [['type' => 'danger', 'message' => 'Der letzte aktive MFA-Faktor kann nicht entfernt werden.']],
            'channel_created' => [['type' => 'success', 'message' => 'Neuer Alarmierungskanal wurde verschlüsselt gespeichert.']],
            'channel_updated' => [['type' => 'success', 'message' => 'Alarmierungskanal wurde aktualisiert.']],
            'channel_deleted' => [['type' => 'success', 'message' => 'Alarmierungskanal wurde entfernt.']],
            default => [],
        };
    }

    /**
     * @param list<string> $allowed
     *
     * @return array<string, mixed>
     */
    private function extractAllowed(ServerRequestInterface $request, array $allowed): array
    {
        $raw = $request->getParsedBody();
        /** @var array<string, mixed> $arr */
        $arr = is_array($raw) ? $raw : [];

        return $this->authorizationService->filterAllowedInputFields($arr, $allowed);
    }

    private function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return $value === 1;
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function wantsHtml(ServerRequestInterface $request): bool
    {
        return str_contains(strtolower($request->getHeaderLine('Accept')), 'text/html');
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

    /**
     * @param array<string, mixed> $context
     */
    private function html(ResponseInterface $response, int $statusCode, string $template, array $context): ResponseInterface
    {
        $html = $this->twig->render($template, $context);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
