<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SessionService;
use App\Application\Service\Setup\SetupAlreadyCompletedException;
use App\Application\Service\Setup\SetupService;
use App\Application\Service\Setup\SetupValidationException;
use App\Config\BootstrapConfig;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Exception\HttpNotFoundException;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für den Erst-Setup-Assistenten (`/setup`, T2.3).
 *
 * Sperrt sich dauerhaft mit HTTP 404, sobald mindestens ein Benutzer existiert.
 */
final readonly class SetupController
{
    public function __construct(
        private SetupService $setupService,
        private AuthorizationService $authorizationService,
        private SessionService $sessionService,
        private CookieHelper $cookieHelper,
        private BootstrapConfig $config,
        private TwigEnvironment $twig,
    ) {
    }

    public function show(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        if ($this->setupService->isSetupCompleted()) {
            throw new HttpNotFoundException($request);
        }

        $envReport = $this->setupService->checkEnvironment();
        $csrfToken = $this->getCsrfToken($request);

        if ($this->wantsJson($request)) {
            $items = array_map(
                static fn ($item): array => [
                    'id' => $item->id,
                    'label' => $item->label,
                    'passed' => $item->passed,
                    'details' => $item->details,
                    'required' => $item->required,
                ],
                $envReport->items,
            );

            return $this->jsonResponse($response, 200, [
                'setup_required' => true,
                'environment_ok' => $envReport->allRequiredPassed(),
                'checks' => $items,
            ]);
        }

        $html = $this->twig->render('setup/index.html.twig', [
            'csrf_token' => $csrfToken,
            'checks' => $envReport->items,
            'environment_ok' => $envReport->allRequiredPassed(),
            'errors' => [],
            'form' => [
                'username' => '',
                'email' => '',
                'app_name' => 'Heartbeat Monitoring',
            ],
        ]);

        $response = $response->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
    }

    public function submit(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        if ($this->setupService->isSetupCompleted()) {
            throw new HttpNotFoundException($request);
        }

        $rawBody = $request->getParsedBody();
        /** @var array<string, mixed> $bodyArray */
        $bodyArray = is_array($rawBody) ? $rawBody : [];

        // ASVS V15.3.3: Strikte Feld-Whitelist gegen Mass-Assignment.
        $input = $this->authorizationService->filterAllowedInputFields($bodyArray, [
            'username',
            'email',
            'password',
            'password_confirm',
            'app_name',
        ]);

        $username = is_string($input['username'] ?? null) ? $input['username'] : '';
        $email = is_string($input['email'] ?? null) ? $input['email'] : '';
        $password = is_string($input['password'] ?? null) ? $input['password'] : '';
        $passwordConfirm = is_string($input['password_confirm'] ?? null) ? $input['password_confirm'] : '';
        $appName = is_string($input['app_name'] ?? null) ? $input['app_name'] : 'Heartbeat Monitoring';

        $serverParams = $request->getServerParams();
        $ipAddress = is_string($serverParams['REMOTE_ADDR'] ?? null) ? $serverParams['REMOTE_ADDR'] : '127.0.0.1';
        $userAgent = $request->getHeaderLine('User-Agent');

        try {
            $result = $this->setupService->completeSetup(
                username: $username,
                email: $email,
                password: $password,
                passwordConfirm: $passwordConfirm,
                appName: $appName,
                ipAddress: $ipAddress,
                userAgent: $userAgent,
            );
        } catch (SetupAlreadyCompletedException) {
            throw new HttpNotFoundException($request);
        } catch (SetupValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->jsonResponse($response, 422, [
                    'error' => 'Validierung fehlgeschlagen.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            $envReport = $this->setupService->checkEnvironment();
            $html = $this->twig->render('setup/index.html.twig', [
                'csrf_token' => $this->getCsrfToken($request),
                'checks' => $envReport->items,
                'environment_ok' => $envReport->allRequiredPassed(),
                'errors' => $exception->getErrors(),
                'form' => [
                    'username' => trim($username),
                    'email' => trim($email),
                    'app_name' => trim($appName) !== '' ? trim($appName) : 'Heartbeat Monitoring',
                ],
            ]);

            $response = $response
                ->withStatus(422)
                ->withHeader('Content-Type', 'text/html; charset=UTF-8');
            $response->getBody()->write($html);

            return $response;
        }

        // Initiale gehärtete Session-Cookie direkt anhängen (für unmittelbares MFA-Onboarding).
        $response = $this->cookieHelper->attachSessionCookie(
            $response,
            $result->initialSession,
            $this->sessionService->getAbsoluteTimeoutSeconds(),
        );

        $cronUrl = 'https://' . $this->config->pingHost . '/cron/run';

        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, 201, [
                'status' => 'completed',
                'admin_username' => $result->adminUser->getUsername(),
                'must_setup_mfa' => $result->adminUser->mustSetupMfa(),
                'cron_endpoint' => $cronUrl,
                'cron_token' => $result->rawCronToken,
            ]);
        }

        $html = $this->twig->render('setup/complete.html.twig', [
            'admin_username' => $result->adminUser->getUsername(),
            'cron_endpoint' => $cronUrl,
            'cron_token' => $result->rawCronToken,
        ]);

        $response = $response
            ->withStatus(201)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($html);

        return $response;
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
