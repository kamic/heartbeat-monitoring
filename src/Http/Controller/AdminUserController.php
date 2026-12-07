<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountValidationException;
use App\Application\Service\Account\UserManagementService;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Administrativer HTTP-Controller für Benutzerverwaltung & globalen Session-Widerruf (T2.6).
 */
final readonly class AdminUserController
{
    public function __construct(
        private UserManagementService $userManagementService,
        private AuthorizationService $authorizationService,
    ) {
    }

    public function listUsers(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $users = $this->userManagementService->listUsers($actor, $this->getRemoteIp($request));
        $projected = array_map(fn (User $u): array => $this->projectUser($u), $users);

        return $this->json($response, 200, ['users' => $projected]);
    }

    public function createUser(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['username', 'email', 'password', 'role', 'location_ids']);
        $username = is_string($input['username'] ?? null) ? $input['username'] : '';
        $email = is_string($input['email'] ?? null) ? $input['email'] : '';
        $password = is_string($input['password'] ?? null) ? $input['password'] : '';
        $role = UserRole::tryFrom(is_string($input['role'] ?? null) ? $input['role'] : '') ?? UserRole::Viewer;
        $locationIds = $this->extractIntList($input['location_ids'] ?? []);

        try {
            $created = $this->userManagementService->createUser(
                actor: $actor,
                username: $username,
                email: $email,
                initialPassword: $password,
                role: $role,
                locationIds: $locationIds,
                ipAddress: $this->getRemoteIp($request),
            );
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Benutzeranlage fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 201, ['user' => $this->projectUser($created)]);
    }

    /**
     * @param array<string, string> $args
     */
    public function updateUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['email', 'role', 'is_active', 'location_ids']);
        $email = is_string($input['email'] ?? null) ? $input['email'] : '';
        $role = UserRole::tryFrom(is_string($input['role'] ?? null) ? $input['role'] : '') ?? UserRole::Viewer;
        $isActive = $this->toBool($input['is_active'] ?? true);
        $locationIds = $this->extractIntList($input['location_ids'] ?? []);

        try {
            $updated = $this->userManagementService->updateUser(
                actor: $actor,
                targetUserId: $targetId,
                email: $email,
                newRole: $role,
                isActive: $isActive,
                locationIds: $locationIds,
                ipAddress: $this->getRemoteIp($request),
            );
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Benutzeraktualisierung fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['user' => $this->projectUser($updated)]);
    }

    /**
     * @param array<string, string> $args
     */
    public function deactivateUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400]);
        }

        try {
            $revoked = $this->userManagementService->deactivateUser($actor, $targetId, $this->getRemoteIp($request));
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Deaktivierung fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['status' => 'deactivated', 'revoked_sessions' => $revoked]);
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteUser(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400]);
        }

        try {
            $this->userManagementService->deleteUser($actor, $targetId, $this->getRemoteIp($request));
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Benutzerlöschung fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['status' => 'deleted', 'user_id' => $targetId]);
    }

    /**
     * @param array<string, string> $args
     */
    public function revokeUserSessions(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $targetId = $this->parseId($args['id'] ?? '');
        if ($targetId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Benutzer-ID.', 'status' => 400]);
        }

        try {
            $revoked = $this->userManagementService->revokeUserSessions($actor, $targetId, $this->getRemoteIp($request));
        } catch (AccountValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Session-Widerruf fehlgeschlagen.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['status' => 'revoked', 'revoked_sessions' => $revoked]);
    }

    public function revokeAllSessionsGlobal(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $revoked = $this->userManagementService->revokeAllSessionsGlobal($actor, $this->getRemoteIp($request));

        return $this->json($response, 200, ['status' => 'revoked_all_global', 'revoked_sessions' => $revoked]);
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
