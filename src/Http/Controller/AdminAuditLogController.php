<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\SettingsService;
use App\Application\Service\System\AuditLogQueryService;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * Admin-exklusiver, strikt schreibgeschützter HTTP-Controller für das Audit-Log (`/admin/audit-log`, T6.5).
 */
final readonly class AdminAuditLogController
{
    public function __construct(
        private AuditLogQueryService $auditLogQueryService,
        private SettingsService $settingsService,
        private TwigEnvironment $twig,
    ) {
    }

    public function index(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $query = $request->getQueryParams();
        $page = $this->parsePositiveInt($query['page'] ?? null) ?? 1;
        $severity = is_string($query['severity'] ?? null) ? $query['severity'] : null;
        $event = is_string($query['event'] ?? null) ? $query['event'] : null;
        $actorId = $this->parsePositiveInt($query['actor_id'] ?? null);

        $result = $this->auditLogQueryService->queryForAdmin(
            actor: $actor,
            page: $page,
            severityFilter: $severity,
            eventFilter: $event,
            actorUserIdFilter: $actorId,
            ipAddress: $this->getRemoteIp($request),
        );

        if ($this->wantsJson($request)) {
            $jsonItems = array_map(
                static fn (array $item): array => [
                    'id' => $item['id'],
                    'occurred_at' => $item['occurred_at']->format('Y-m-d\TH:i:s\Z'),
                    'event_type' => $item['event_type'],
                    'severity' => $item['severity'],
                    'actor_user_id' => $item['actor_user_id'],
                    'actor_label' => $item['actor_label'],
                    'ip_address' => $item['ip_address'],
                    'target_type' => $item['target_type'],
                    'target_id' => $item['target_id'],
                    'details' => $item['details_pretty'],
                ],
                $result['items'],
            );

            return $this->json($response, 200, [
                'items' => $jsonItems,
                'total' => $result['total'],
                'page' => $result['page'],
                'per_page' => $result['per_page'],
                'total_pages' => $result['total_pages'],
                'filters' => $result['filters'],
            ]);
        }

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $displayTimezone = $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna';

        $html = $this->twig->render('admin/audit_log.html.twig', [
            'app_name' => $appName,
            'current_user' => $actor,
            'current_path' => '/admin/audit-log',
            'csrf_token' => $this->getCsrfToken($request),
            'display_timezone' => $displayTimezone,
            'audit' => $result,
        ]);

        $response = $response
            ->withStatus(200)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    private function parsePositiveInt(mixed $raw): ?int
    {
        if (is_int($raw) && $raw > 0) {
            return $raw;
        }
        if (is_string($raw) && preg_match('/^[1-9]\d*$/', trim($raw)) === 1) {
            return (int) trim($raw);
        }

        return null;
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
