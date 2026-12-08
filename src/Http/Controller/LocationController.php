<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Dashboard\DashboardService;
use App\Application\Service\Location\LocationNotFoundException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Location\LocationValidationException;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use DateTimeImmutable;
use DateTimeZone;
use Exception;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Exception\HttpNotFoundException;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für Standorte (`locations`, T3.1 + HTML-Views in T6.2).
 *
 * - Lese-Endpunkte (`/locations`, `/locations/{id}`): Für authentifizierte `Admin` & `Viewer`
 *   mit IDOR-Schutz (`V8.2.2`) und Feld-Level-Projektion ohne `ping_key` für Viewer (`V8.2.3`).
 *   Liefern bei Browser-Anfragen HTML (Twig Auto-Escaping `V1.2.1`) und bei `Accept: application/json` JSON.
 * - Schreib-Endpunkte: Strikt auf `Admin` begrenzt (`RequireAdminMiddleware` + Service-Check)
 *   mit expliziter Eingabe-Whitelist gegen Mass-Assignment (`V15.3.3`).
 */
final readonly class LocationController
{
    /** @var array<string, string> */
    private const array PAUSE_PRESET_MODIFIERS = [
        '1h' => '+1 hour',
        '4h' => '+4 hours',
        '24h' => '+24 hours',
        '7d' => '+7 days',
    ];

    public function __construct(
        private LocationService $locationService,
        private AuthorizationService $authorizationService,
        private DashboardService $dashboardService,
        private SettingsService $settingsService,
        private TwigEnvironment $twig,
    ) {
    }

    public function showCreateForm(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        return $this->html($response, 200, 'locations/form.html.twig', [
            'app_name' => $this->resolveAppName(),
            'current_user' => $actor,
            'current_path' => '/locations',
            'csrf_token' => $this->getCsrfToken($request),
            'is_edit' => false,
            'location' => null,
            'form_action' => '/locations',
            'form_name' => '',
            'form_errors' => [],
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function showEditForm(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            throw new HttpNotFoundException($request);
        }

        try {
            $location = $this->locationService->getForUser($actor, $locationId, $this->getRemoteIp($request));
        } catch (LocationNotFoundException) {
            throw new HttpNotFoundException($request);
        }

        return $this->html($response, 200, 'locations/form.html.twig', [
            'app_name' => $this->resolveAppName(),
            'current_user' => $actor,
            'current_path' => '/locations/' . $locationId,
            'csrf_token' => $this->getCsrfToken($request),
            'is_edit' => true,
            'location' => $location,
            'form_action' => '/locations/' . $locationId,
            'form_name' => $location->getName(),
            'form_errors' => [],
        ]);
    }

    public function listLocations(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);

        if ($this->wantsJson($request)) {
            $locations = $this->locationService->listForUser($actor);
            $projected = array_map(
                fn (Location $location): array => $this->projectLocation($actor, $location, $ip),
                $locations,
            );

            return $this->json($response, 200, ['locations' => $projected]);
        }

        $queryParams = $request->getQueryParams();
        $searchQuery = is_string($queryParams['q'] ?? null) ? $queryParams['q'] : '';
        $statusFilter = is_string($queryParams['status'] ?? null) ? $queryParams['status'] : DashboardService::FILTER_ALL;

        $overview = $this->dashboardService->getOverview($actor, $searchQuery, $statusFilter, $ip);

        return $this->html($response, 200, 'locations/index.html.twig', [
            'app_name' => $overview->appName,
            'current_user' => $actor,
            'current_path' => '/locations',
            'csrf_token' => $this->getCsrfToken($request),
            'overview' => $overview,
            'flash_messages' => $this->resolveFlashFromQuery($request),
            'form_errors' => [],
            'form_name' => '',
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function getLocation(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $locationId = $this->parseId($args['id'] ?? '');
        if ($locationId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Standort-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $ip = $this->getRemoteIp($request);

        if ($this->wantsJson($request)) {
            try {
                $location = $this->locationService->getForUser($actor, $locationId, $ip);
            } catch (LocationNotFoundException $exception) {
                return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
            }

            return $this->json($response, 200, ['location' => $this->projectLocation($actor, $location, $ip)]);
        }

        $queryParams = $request->getQueryParams();
        $searchQuery = is_string($queryParams['q'] ?? null) ? $queryParams['q'] : '';
        $statusFilter = is_string($queryParams['status'] ?? null) ? $queryParams['status'] : DashboardService::FILTER_ALL;

        try {
            $detail = $this->dashboardService->getLocationDetail($actor, $locationId, $searchQuery, $statusFilter, $ip);
        } catch (LocationNotFoundException) {
            throw new HttpNotFoundException($request);
        }

        return $this->html($response, 200, 'locations/detail.html.twig', [
            'app_name' => $detail->appName,
            'current_user' => $actor,
            'current_path' => '/locations/' . $locationId,
            'csrf_token' => $this->getCsrfToken($request),
            'detail' => $detail,
            'flash_messages' => $this->resolveFlashFromQuery($request),
            'action_errors' => [],
        ]);
    }

    public function createLocation(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['name', 'form_origin']);
        $name = is_string($input['name'] ?? null) ? $input['name'] : '';
        $formOrigin = is_string($input['form_origin'] ?? null) ? trim($input['form_origin']) : '';
        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->create($actor, $name, $ip);
        } catch (LocationValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Standort konnte nicht angelegt werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            if ($formOrigin === 'index') {
                $overview = $this->dashboardService->getOverview($actor, '', DashboardService::FILTER_ALL, $ip);

                return $this->html($response, 422, 'locations/index.html.twig', [
                    'app_name' => $overview->appName,
                    'current_user' => $actor,
                    'current_path' => '/locations',
                    'csrf_token' => $this->getCsrfToken($request),
                    'overview' => $overview,
                    'flash_messages' => [],
                    'form_errors' => $exception->getErrors(),
                    'form_name' => trim($name),
                ]);
            }

            return $this->html($response, 422, 'locations/form.html.twig', [
                'app_name' => $this->resolveAppName(),
                'current_user' => $actor,
                'current_path' => '/locations',
                'csrf_token' => $this->getCsrfToken($request),
                'is_edit' => false,
                'location' => null,
                'form_action' => '/locations',
                'form_name' => trim($name),
                'form_errors' => $exception->getErrors(),
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 201, ['location' => $this->projectLocation($actor, $location, $ip)]);
        }

        $createdId = $location->getId();

        return $response
            ->withStatus(303)
            ->withHeader('Location', $createdId !== null ? '/locations/' . $createdId . '?notice=created' : '/locations?notice=created');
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
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (LocationValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Standort konnte nicht aktualisiert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $existing = $this->locationService->getForUser($actor, $locationId, $ip);

            return $this->html($response, 422, 'locations/form.html.twig', [
                'app_name' => $this->resolveAppName(),
                'current_user' => $actor,
                'current_path' => '/locations/' . $locationId,
                'csrf_token' => $this->getCsrfToken($request),
                'is_edit' => true,
                'location' => $existing,
                'form_action' => '/locations/' . $locationId,
                'form_name' => trim($name),
                'form_errors' => $exception->getErrors(),
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['location' => $this->projectLocation($actor, $location, $ip)]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/locations/' . $locationId . '?notice=updated');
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
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'ping_key_rotated',
                'location' => $this->projectLocation($actor, $location, $ip),
            ]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/locations/' . $locationId . '?notice=key_rotated');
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

        $input = $this->extractAllowed($request, ['is_paused', 'paused_until', 'pause_preset']);
        $paused = $this->toBool($input['is_paused'] ?? false);

        $pausedUntil = null;
        $rawPreset = is_string($input['pause_preset'] ?? null) ? strtolower(trim($input['pause_preset'])) : '';
        $rawPausedUntil = $input['paused_until'] ?? null;

        if ($paused) {
            if ($rawPreset !== '' && isset(self::PAUSE_PRESET_MODIFIERS[$rawPreset])) {
                $pausedUntil = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
                    ->modify(self::PAUSE_PRESET_MODIFIERS[$rawPreset]);
            } elseif (is_string($rawPausedUntil) && trim($rawPausedUntil) !== '') {
                $parsed = $this->parseDateTime(trim($rawPausedUntil));
                if ($parsed === null) {
                    $errors = ['Ungültiges Datums-/Zeitformat für paused_until (ISO-8601 erwartet).'];
                    if ($this->wantsJson($request)) {
                        return $this->json($response, 422, [
                            'error' => 'Standort-Pause konnte nicht gespeichert werden.',
                            'errors' => $errors,
                        ]);
                    }

                    $detail = $this->dashboardService->getLocationDetail($actor, $locationId, '', DashboardService::FILTER_ALL, $this->getRemoteIp($request));

                    return $this->html($response, 422, 'locations/detail.html.twig', [
                        'app_name' => $detail->appName,
                        'current_user' => $actor,
                        'current_path' => '/locations/' . $locationId,
                        'csrf_token' => $this->getCsrfToken($request),
                        'detail' => $detail,
                        'flash_messages' => [],
                        'action_errors' => $errors,
                    ]);
                }
                $pausedUntil = $parsed;
            }
        }

        $ip = $this->getRemoteIp($request);

        try {
            $location = $this->locationService->setPause($actor, $locationId, $paused, $pausedUntil, $ip);
        } catch (LocationNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (LocationValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Standort-Pause konnte nicht gespeichert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $detail = $this->dashboardService->getLocationDetail($actor, $locationId, '', DashboardService::FILTER_ALL, $ip);

            return $this->html($response, 422, 'locations/detail.html.twig', [
                'app_name' => $detail->appName,
                'current_user' => $actor,
                'current_path' => '/locations/' . $locationId,
                'csrf_token' => $this->getCsrfToken($request),
                'detail' => $detail,
                'flash_messages' => [],
                'action_errors' => $exception->getErrors(),
            ]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => $location->isPaused() ? 'paused' : 'resumed',
                'location' => $this->projectLocation($actor, $location, $ip),
            ]);
        }

        $notice = $location->isPaused() ? 'paused' : 'resumed';

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/locations/' . $locationId . '?notice=' . $notice);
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
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deleted', 'location_id' => $locationId]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/locations?notice=deleted');
    }

    /**
     * @return list<array{type: string, message: string}>
     */
    private function resolveFlashFromQuery(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        $notice = is_string($query['notice'] ?? null) ? trim($query['notice']) : '';

        return match ($notice) {
            'created' => [['type' => 'success', 'message' => 'Standort wurde erfolgreich angelegt.']],
            'updated' => [['type' => 'success', 'message' => 'Standort wurde erfolgreich aktualisiert.']],
            'paused' => [['type' => 'warning', 'message' => 'Standort-Wartungsmodus (Pause) wurde aktiviert.']],
            'resumed' => [['type' => 'success', 'message' => 'Standort-Überwachung wurde wieder fortgesetzt.']],
            'key_rotated' => [['type' => 'success', 'message' => 'Der Standort-Ping-Key wurde neu erzeugt. Der bisherige Key ist sofort ungültig.']],
            'deleted' => [['type' => 'info', 'message' => 'Standort wurde gelöscht.']],
            default => [],
        };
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

    private function resolveAppName(): string
    {
        $configured = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';

        return trim($configured) !== '' ? trim($configured) : 'Heartbeat Monitoring';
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
     * @param array<string, mixed> $context
     */
    private function html(ResponseInterface $response, int $statusCode, string $template, array $context): ResponseInterface
    {
        $rendered = $this->twig->render($template, $context);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($rendered);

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
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
