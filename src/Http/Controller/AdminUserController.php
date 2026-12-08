<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountValidationException;
use App\Application\Service\Account\UserManagementService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\UserRole;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * Administrativer HTTP-Controller für Benutzerverwaltung & globalen Session-Widerruf (T2.6 + HTML-UI in T6.5).
 */
final readonly class AdminUserController
{
    public function __construct(
        private UserManagementService $userManagementService,
        private LocationService $locationService,
        private SessionService $sessionService,
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
    }

    public function listUsers(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);
        $users = $this->userManagementService->listUsers($actor, $ip);

        if ($this->wantsJson($request)) {
            $projected = array_map(fn (User $u): array => $this->projectUser($u), $users);

            return $this->json($response, 200, ['users' => $projected]);
        }

        return $this->renderUsersPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $users,
            [],
            $this->buildFlashFromQuery($request),
        );
    }

    public function createUser(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, ['username', 'email', 'password', 'role', 'location_ids']);
        $username = is_string($input['username'] ?? null) ? $input['username'] : '';
        $email = is_string($input['email'] ?? null) ? $input['email'] : '';
        $password = is_string($input['password'] ?? null) ? $input['password'] : '';
        $role = UserRole::tryFrom(is_string($input['role'] ?? null) ? $input['role'] : '') ?? UserRole::Viewer;
        $locationIds = $this->extractIntList($input['location_ids'] ?? []);
        $ip = $this->getRemoteIp($request);

        try {
            $created = $this->userManagementService->createUser(
                actor: $actor,
                username: $username,
                email: $email,
                initialPassword: $password,
                role: $role,
                locationIds: $locationIds,
                ipAddress: $ip,
            );
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Benutzeranlage fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $users = $this->userManagementService->listUsers($actor, $ip);

            return $this->renderUsersPage(
                $request,
                $response,
                422,
                $actor,
                $session,
                $users,
                $exception->getErrors(),
                [],
                [
                    'username' => $username,
                    'email' => $email,
                    'role' => $role->value,
                    'location_ids' => $locationIds,
                ],
            );
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 201, ['user' => $this->projectUser($created)]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/users?notice=created');
    }

    /**
     * @param array<string, string> $args
     */
    public function updateUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400])
                : $response->withStatus(303)->withHeader('Location', '/admin/users');
        }

        $input = $this->extractAllowed($request, ['email', 'role', 'is_active', 'location_ids']);
        $email = is_string($input['email'] ?? null) ? $input['email'] : '';
        $role = UserRole::tryFrom(is_string($input['role'] ?? null) ? $input['role'] : '') ?? UserRole::Viewer;
        $isActive = $this->toBool($input['is_active'] ?? true);
        $locationIds = $this->extractIntList($input['location_ids'] ?? []);
        $ip = $this->getRemoteIp($request);

        try {
            $updated = $this->userManagementService->updateUser(
                actor: $actor,
                targetUserId: $targetId,
                email: $email,
                newRole: $role,
                isActive: $isActive,
                locationIds: $locationIds,
                ipAddress: $ip,
            );
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Benutzeraktualisierung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $users = $this->userManagementService->listUsers($actor, $ip);

            return $this->renderUsersPage($request, $response, 422, $actor, $session, $users, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['user' => $this->projectUser($updated)]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/users?notice=updated');
    }

    /**
     * @param array<string, string> $args
     */
    public function deactivateUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400])
                : $response->withStatus(303)->withHeader('Location', '/admin/users');
        }

        $ip = $this->getRemoteIp($request);
        try {
            $revoked = $this->userManagementService->deactivateUser($actor, $targetId, $ip);
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Deaktivierung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $users = $this->userManagementService->listUsers($actor, $ip);

            return $this->renderUsersPage($request, $response, 422, $actor, $session, $users, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deactivated', 'revoked_sessions' => $revoked]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/users?notice=deactivated');
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400])
                : $response->withStatus(303)->withHeader('Location', '/admin/users');
        }

        $ip = $this->getRemoteIp($request);
        try {
            $this->userManagementService->deleteUser($actor, $targetId, $ip);
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Benutzerlöschung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $users = $this->userManagementService->listUsers($actor, $ip);

            return $this->renderUsersPage($request, $response, 422, $actor, $session, $users, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deleted', 'user_id' => $targetId]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/users?notice=deleted');
    }

    /**
     * @param array<string, string> $args
     */
    public function revokeUserSessions(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400])
                : $response->withStatus(303)->withHeader('Location', '/admin/users');
        }

        $ip = $this->getRemoteIp($request);
        try {
            $revoked = $this->userManagementService->revokeUserSessions($actor, $targetId, $ip);
        } catch (AccountValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Session-Widerruf fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $users = $this->userManagementService->listUsers($actor, $ip);

            return $this->renderUsersPage($request, $response, 422, $actor, $session, $users, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'revoked', 'revoked_sessions' => $revoked]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/users?notice=sessions_revoked');
    }

    public function revokeAllSessionsGlobal(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $revoked = $this->userManagementService->revokeAllSessionsGlobal($actor, $this->getRemoteIp($request));

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'revoked_all_global', 'revoked_sessions' => $revoked]);
        }

        return $response->withStatus(303)->withHeader('Location', '/login');
    }

    /**
     * @param list<User> $users
     * @param list<string> $formErrors
     * @param list<array{type: string, message: string}> $flashMessages
     * @param array<string, mixed> $createDraft
     */
    private function renderUsersPage(
        ServerRequestInterface $request,
        ResponseInterface $response,
        int $statusCode,
        User $actor,
        UserSession $session,
        array $users,
        array $formErrors,
        array $flashMessages,
        array $createDraft = [],
    ): ResponseInterface {
        $locations = $this->locationService->listForUser($actor);
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $displayTimezone = $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna';

        $projectedUsers = [];
        foreach ($users as $u) {
            $item = $this->projectUser($u);
            $item['active_session_count'] = count($this->sessionService->listActiveForUser($u));
            $item['is_self'] = $actor->getId() !== null && $actor->getId() === $u->getId();
            $item['location_names'] = array_map(
                static fn ($loc): string => $loc->getName(),
                $u->getLocations()->toArray(),
            );
            $projectedUsers[] = $item;
        }

        $html = $this->twig->render('admin/users.html.twig', [
            'app_name' => $appName,
            'display_timezone' => $displayTimezone,
            'current_user' => $actor,
            'current_path' => '/admin/users',
            'csrf_token' => $this->getCsrfToken($request),
            'users' => $projectedUsers,
            'locations' => $locations,
            'is_recently_authenticated' => $this->sessionService->isRecentlyAuthenticated($session),
            'form_errors' => $formErrors,
            'flash_messages' => $flashMessages,
            'create_draft' => $createDraft,
        ]);

        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @return list<array{type: string, message: string}>
     */
    private function buildFlashFromQuery(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        $notice = is_string($query['notice'] ?? null) ? trim($query['notice']) : '';

        return match ($notice) {
            'created' => [['type' => 'success', 'message' => 'Benutzerkonto wurde angelegt. Beim ersten Login ist zwingend MFA einzurichten.']],
            'updated' => [['type' => 'success', 'message' => 'Benutzerkonto und Standort-Zuweisungen wurden aktualisiert.']],
            'deactivated' => [['type' => 'warning', 'message' => 'Benutzerkonto wurde deaktiviert und alle aktiven Sitzungen sofort beendet.']],
            'deleted' => [['type' => 'success', 'message' => 'Benutzerkonto wurde dauerhaft entfernt.']],
            'sessions_revoked' => [['type' => 'success', 'message' => 'Alle aktiven Sitzungen des Benutzers wurden beendet.']],
            default => [],
        };
    }

    /**
     * Minimale, sichere Benutzer-Projektion (ASVS V15.3.1: niemals Passwort-Hash oder TOTP-Secret!).
     *
     * @return array<string, mixed>
     */
    private function projectUser(User $user): array
    {
        $locationIds = [];
        foreach ($user->getLocations() as $location) {
            if ($location->getId() !== null) {
                $locationIds[] = $location->getId();
            }
        }

        return [
            'id' => $user->getId(),
            'username' => $user->getUsername(),
            'email' => $user->getEmail(),
            'role' => $user->getRole()->value,
            'is_active' => $user->isActive(),
            'must_setup_mfa' => $user->mustSetupMfa(),
            'totp_enabled' => $user->isTotpEnabled(),
            'location_ids' => $locationIds,
            'created_at' => $user->getCreatedAt()->format('Y-m-d\TH:i:s\Z'),
        ];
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

    /**
     * @return list<int>
     */
    private function extractIntList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $ids = [];
        foreach ($raw as $item) {
            if (is_int($item) && $item > 0) {
                $ids[] = $item;
            } elseif (is_string($item) && preg_match('/^\d+$/', $item) === 1) {
                $ids[] = (int) $item;
            }
        }

        return array_values(array_unique($ids));
    }

    private function parseId(string $raw): ?int
    {
        return preg_match('/^\d+$/', $raw) === 1 ? (int) $raw : null;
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
