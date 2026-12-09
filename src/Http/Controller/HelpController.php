<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\Help\HelpCodeSnippet;
use App\Application\Service\Help\HelpDocumentationService;
use App\Application\Service\Help\HelpEndpointStatus;
use App\Application\Service\Help\HelpSectionData;
use App\Application\Service\Help\HelpTopicSummary;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für die integrierten Hilfeseiten (`/help` und `/help/{section}`, T6.6).
 *
 * Sicherheitsgarantien (OWASP ASVS 5.0.0):
 * - V1.2.1: Alle dynamischen URLs und Beispiel-Skripte werden per Twig Auto-Escaping gerendert.
 * - V13.4.5: Ausschließlich hinter `RequireAuthMiddleware` (UI-Subdomain) erreichbar; niemals öffentlich.
 */
final readonly class HelpController
{
    public function __construct(
        private HelpDocumentationService $helpService,
        private TwigEnvironment $twig,
    ) {
    }

    public function index(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.'])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $overview = $this->helpService->getOverview($actor);

        if ($this->wantsJson($request)) {
            $payload = [
                'app_name' => $overview->appName,
                'ping_base_url' => $overview->pingBaseUrl,
                'topics' => array_map(
                    static fn (HelpTopicSummary $topic): array => [
                        'slug' => $topic->slug,
                        'title' => $topic->title,
                        'summary' => $topic->summary,
                        'path' => '/help/' . $topic->slug,
                    ],
                    $overview->topics,
                ),
            ];

            if ($overview->isAdmin) {
                $payload['endpoints'] = array_map(
                    static fn (HelpEndpointStatus $status): array => [
                        'key' => $status->key,
                        'label' => $status->label,
                        'enabled' => $status->enabled,
                    ],
                    $overview->endpointStatuses,
                );
            }

            return $this->json($response, 200, $payload);
        }

        $html = $this->twig->render('help/index.html.twig', [
            'app_name' => $overview->appName,
            'current_user' => $actor,
            'current_path' => '/help',
            'csrf_token' => $this->getCsrfToken($request),
            'overview' => $overview,
        ]);

        return $this->html($response, 200, $html);
    }

    /**
     * @param array<string, string> $args
     */
    public function showSection(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $args = [],
    ): ResponseInterface {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.'])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $slug = strtolower(trim($args['section'] ?? ''));
        $section = $this->helpService->getSection($actor, $slug);

        if (!$section instanceof HelpSectionData) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 404, ['error' => 'Hilfeseite nicht gefunden.']);
            }

            $overview = $this->helpService->getOverview($actor);
            $html = $this->twig->render('help/not_found.html.twig', [
                'app_name' => $overview->appName,
                'current_user' => $actor,
                'current_path' => '/help',
                'csrf_token' => $this->getCsrfToken($request),
                'overview' => $overview,
            ]);

            return $this->html($response, 404, $html);
        }

        if ($this->wantsJson($request)) {
            $payload = [
                'app_name' => $section->appName,
                'section' => [
                    'slug' => $section->topic->slug,
                    'title' => $section->topic->title,
                    'summary' => $section->topic->summary,
                ],
                'ping_base_url' => $section->pingBaseUrl,
                'urls' => $section->urls,
                'snippets' => array_map(
                    static fn (HelpCodeSnippet $snippet): array => [
                        'id' => $snippet->id,
                        'title' => $snippet->title,
                        'language' => $snippet->language,
                        'description' => $snippet->description,
                        'code' => $snippet->code,
                    ],
                    $section->snippets,
                ),
            ];

            return $this->json($response, 200, $payload);
        }

        $html = $this->twig->render('help/section.html.twig', [
            'app_name' => $section->appName,
            'current_user' => $actor,
            'current_path' => '/help/' . $section->topic->slug,
            'csrf_token' => $this->getCsrfToken($request),
            'section' => $section,
        ]);

        return $this->html($response, 200, $html);
    }

    private function getCsrfToken(ServerRequestInterface $request): string
    {
        $token = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        return is_string($token) ? $token : '';
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function html(ResponseInterface $response, int $statusCode, string $html): ResponseInterface
    {
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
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
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
