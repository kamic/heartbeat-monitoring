<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountService;
use App\Application\Service\Account\AccountValidationException;
use App\Application\Service\SessionService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * HTTP-Controller für die Konto-Selbstverwaltung (Passwort, E-Mail, eigene Sessions, T2.6).
 */
final readonly class AccountController
{
    public function __construct(
        private AccountService $accountService,
        private AuthorizationService $authorizationService,
        private SessionService $sessionService,
        private CookieHelper $cookieHelper,
    ) {
    }

    public function listSessions(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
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
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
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
            return $this->json($response, 422, [
                'error' => 'Passwortänderung fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        $response = $this->cookieHelper->attachSessionCookie(
            $response,
            $result['session'],
            $this->sessionService->getAbsoluteTimeoutSeconds(),
        );

        return $this->json($response, 200, [
            'status' => 'password_changed',
            'revoked_other_sessions' => $result['revoked_other_sessions'],
        ]);
    }

    public function changeEmail(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['email']);
        $newEmail = is_string($input['email'] ?? null) ? $input['email'] : '';

        try {
            $this->accountService->changeEmail($user, $session, $newEmail, $this->getRemoteIp($request));
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'E-Mail-Änderung fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['status' => 'email_changed', 'email' => $user->getEmail()]);
    }

    /**
     * @param array<string, string> $args
     */
    public function revokeSession(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $sessionIdHash = $args['id'] ?? '';
        if (preg_match('/^[0-9a-f]{64}$/', $sessionIdHash) !== 1) {
            return $this->json($response, 400, ['error' => 'Ungültige Session-ID.', 'status' => 400]);
        }

        $revoked = $this->accountService->revokeOwnSession($user, $session, $sessionIdHash, $this->getRemoteIp($request));

        return $this->json($response, 200, ['status' => $revoked ? 'revoked' : 'not_found']);
    }

    public function revokeOtherSessions(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $count = $this->accountService->revokeAllOtherOwnSessions($user, $session, $this->getRemoteIp($request));

        return $this->json($response, 200, ['status' => 'revoked_others', 'revoked_count' => $count]);
    }

    public function updateNotifications(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$user instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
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
            return $this->json($response, 422, [
                'error' => 'Benachrichtigungseinstellungen ungültig.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, [
            'status' => 'preferences_updated',
            'quiet_hours_enabled' => $user->isQuietHoursEnabled(),
            'quiet_hours_start' => $user->getQuietHoursStart(),
            'quiet_hours_end' => $user->getQuietHoursEnd(),
            'timezone' => $user->getQuietHoursTz(),
            'daily_digest_enabled' => $user->isDailyDigestEnabled(),
        ]);
    }

    public function disableTotp(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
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
            return $this->json($response, 422, [
                'error' => 'TOTP konnte nicht deaktiviert werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, [
            'status' => 'totp_disabled',
            'revoked_other_sessions' => $revokedCount,
        ]);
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
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
