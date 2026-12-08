<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\Dashboard\DashboardDeviceSummary;
use App\Application\Service\Dashboard\DashboardLocationCard;
use App\Application\Service\Dashboard\DashboardMetricPreview;
use App\Application\Service\Dashboard\DashboardService;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für das zentrale Übersichts-Dashboard (`/`, T6.2).
 *
 * Liefert standardmäßig HTML (Twig mit Auto-Escaping nach ASVS V1.2.1) und unterstützt
 * bei `Accept: application/json` eine kompakte JSON-Projektion ohne sensible Felder (BOPLA).
 */
final readonly class DashboardController
{
    public function __construct(
        private DashboardService $dashboardService,
        private TwigEnvironment $twig,
    ) {
    }

    public function index(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $response->withStatus(302)->withHeader('Location', '/login');
        }

        $queryParams = $request->getQueryParams();
        $searchQuery = is_string($queryParams['q'] ?? null) ? $queryParams['q'] : '';
        $statusFilter = is_string($queryParams['status'] ?? null) ? $queryParams['status'] : DashboardService::FILTER_ALL;
        $ip = $this->getRemoteIp($request);

        $overview = $this->dashboardService->getOverview(
            actor: $actor,
            searchQuery: $searchQuery,
            statusFilter: $statusFilter,
            ipAddress: $ip,
        );

        if ($this->wantsJson($request)) {
            $payload = [
                'app_name' => $overview->appName,
                'kpis' => $overview->kpis,
                'cron' => [
                    'state' => $overview->cronHealthState,
                    'is_healthy' => $overview->cronStatus->isHealthy,
                    'last_run_at' => $overview->cronStatus->lastRunAt?->format(DATE_ATOM),
                    'last_status' => $overview->cronStatus->lastStatus,
                    'last_duration_ms' => $overview->cronStatus->lastDurationMs,
                ],
                'filter' => [
                    'q' => $overview->filterQuery,
                    'status' => $overview->filterStatus,
                ],
                'locations' => array_map(
                    static fn (DashboardLocationCard $card): array => [
                        'id' => $card->id,
                        'name' => $card->name,
                        'is_paused' => $card->isPaused,
                        'is_effectively_paused' => $card->isEffectivelyPaused,
                        'paused_until' => $card->pausedUntil?->format(DATE_ATOM),
                        'overall_status' => $card->overallStatus->value,
                        'counts' => $card->counts,
                        'devices' => array_map(
                            static fn (DashboardDeviceSummary $device): array => [
                                'id' => $device->id,
                                'name' => $device->name,
                                'placement' => $device->placement,
                                'slug' => $device->slug,
                                'status' => $device->effectiveStatus->value,
                                'is_effectively_paused' => $device->isEffectivelyPaused,
                                'last_ping_at' => $device->lastPingAt?->format(DATE_ATOM),
                                'next_due_at' => $device->nextDueAt?->format(DATE_ATOM),
                                'metrics' => array_map(
                                    static fn (DashboardMetricPreview $metric): array => [
                                        'key' => $metric->key,
                                        'value' => $metric->displayValue,
                                        'unit' => $metric->unit,
                                    ],
                                    $device->metricPreviews,
                                ),
                            ],
                            $card->devices,
                        ),
                    ],
                    $overview->locations,
                ),
            ];

            // ASVS V13.4.5: Update-Banner ausschließlich für Admins im Payload enthalten
            if ($actor->isAdmin() && $overview->updateBanner !== null) {
                $payload['update_banner'] = $overview->updateBanner;
            }

            return $this->json($response, 200, $payload);
        }

        $html = $this->twig->render('dashboard/index.html.twig', [
            'app_name' => $overview->appName,
            'current_user' => $actor,
            'current_path' => '/',
            'csrf_token' => $this->getCsrfToken($request),
            'overview' => $overview,
            'update_banner' => $actor->isAdmin() ? $overview->updateBanner : null,
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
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
