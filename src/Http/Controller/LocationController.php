<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Location\LocationNotFoundException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Location\LocationValidationException;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * HTTP-Controller für Standorte (`locations`, T3.1).
 *
 * - Lese-Endpunkte (`/locations`, `/locations/{id}`): Für authentifizierte `Admin` & `Viewer`
 *   mit IDOR-Schutz (`V8.2.2`) und Feld-Level-Projektion ohne `ping_key` für Viewer (`V8.2.3`).
 * - Schreib-Endpunkte: Strikt auf `Admin` begrenzt (`RequireAdminMiddleware` + Service-Check)
 *   mit expliziter Eingabe-Whitelist gegen Mass-Assignment (`V15.3.3`).
 */
final readonly class LocationController
{
    public function __construct(
        private LocationService $locationService,
        private AuthorizationService $authorizationService,
    ) {
    }

    public function listLocations(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $ip = $this->getRemoteIp($request);
        $locations = $this->locationService->listForUser($actor);
        $projected = array_map(
            fn (Location $location): array => $this->projectLocation($actor, $location, $ip),
            $locations,
        );

        return $this->json($response, 200, ['locations' => $projected]);
    }

    /**
     * @param array<string, string> $args
     */
    public function getLocation(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->getForUser($actor, $locationId, $ip);
        } catch (LocationNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, ['location' => $this->projectLocation($actor, $location, $ip)]);
    }

    public function createLocation(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['name']);
        $name = is_string($input['name'] ?? null) ? $input['name'] : '';
        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->create($actor, $name, $ip);
        } catch (LocationValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Standort konnte nicht angelegt werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 201, ['location' => $this->projectLocation($actor, $location, $ip)]);
    }

    /**
     * @param array<string, string> $args
     */
    public function updateLocation(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['name']);
        $name = is_string($input['name'] ?? null) ? $input['name'] : '';
        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->update($actor, $locationId, $name, $ip);
        } catch (LocationNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        } catch (LocationValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Standort konnte nicht aktualisiert werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, ['location' => $this->projectLocation($actor, $location, $ip)]);
    }

    /**
     * @param array<string, string> $args
     */
    public function rotatePingKey(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->rotatePingKey($actor, $locationId, $ip);
        } catch (LocationNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, [
            'status' => 'ping_key_rotated',
            'location' => $this->projectLocation($actor, $location, $ip),
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function setPause(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['is_paused', 'paused_until']);
        $paused = $this->toBool($input['is_paused'] ?? false);

        $pausedUntil = null;
        $rawPausedUntil = $input['paused_until'] ?? null;
        if ($paused && is_string($rawPausedUntil) && trim($rawPausedUntil) !== '') {
            $parsed = $this->parseDateTime(trim($rawPausedUntil));
            if ($parsed === null) {
                return $this->json($response, 422, [
                    'error' => 'Standort-Pause konnte nicht gespeichert werden.',
                    'errors' => ['Ungültiges Datums-/Zeitformat für paused_until (ISO-8601 erwartet).'],
                ]);
            }
            $pausedUntil = $parsed;
        }

        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->setPause($actor, $locationId, $paused, $pausedUntil, $ip);
        } catch (LocationNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        } catch (LocationValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Standort-Pause konnte nicht gespeichert werden.',
                'errors' => $exception->getErrors(),
            ]);
        }

        return $this->json($response, 200, [
            'status' => $location->isPaused() ? 'paused' : 'resumed',
            'location' => $this->projectLocation($actor, $location, $ip),
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteLocation(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400]);
        }

        try {
            $this->locationService->delete($actor, $locationId, $this->getRemoteIp($request));
        } catch (LocationNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, ['status' => 'deleted', 'location_id' => $locationId]);
    }

    /**
     * @return array<string, mixed>
     */
    private function projectLocation(User $actor, Location $location, string $ip): array
    {
        $projected = $this->authorizationService->projectLocationForUser($actor, $location, $ip);
        $projected['is_effectively_paused'] = $this->locationService->isEffectivelyPaused($location);

        return $projected;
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

    private function parseId(string $raw): ?int
    {
        if (preg_match('/^[1-9][0-9]*$/', $raw) !== 1) {
            return null;
        }

        return (int) $raw;
    }

    private function parseDateTime(string $raw): ?DateTimeImmutable
    {
        if (preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/', $raw) !== 1) {
            return null;
        }

        try {
            return (new DateTimeImmutable($raw, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
        } catch (Exception) {
            return null;
        }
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
