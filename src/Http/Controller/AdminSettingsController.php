<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SessionService;
use App\Application\Service\System\AdminSettingsService;
use App\Application\Service\System\AdminSettingsValidationException;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\Middleware\SessionMiddleware;
use DateTimeZone;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * Admin-exklusiver HTTP-Controller für Systemeinstellungen, Endpunkt-Toggles,
 * SMTP-/IMAP-/Watchdog-Tests und Cron-Token-Rotation (T6.5).
 *
 * Geschützt durch `RequireAuthMiddleware` + `RequireAdminMiddleware` (Viewer -> 403, ASVS V8.2.1 / V13.4.5).
 * Cron-Token-Rotation erfordert zusätzlich `RequireRecentAuthMiddleware` (ASVS V7.5.1).
 */
final readonly class AdminSettingsController
{
    /** @var list<string> */
    private const array COMMON_TIMEZONES = [
        'Europe/Vienna',
        'Europe/Berlin',
        'Europe/Zurich',
        'UTC',
        'Europe/London',
        'America/New_York',
    ];

    /** @var list<string> */
    private const array ALLOWED_SETTINGS_FIELDS = [
        'app_name',
        'app_timezone',
        'session_idle_timeout_minutes',
        'session_absolute_timeout_hours',
        'session_max_concurrent',
        'security_hibp_enabled',
        'security_ping_rate_limit',
        'security_max_ping_body_bytes',
        'endpoint_healthchecks',
        'endpoint_uptime_kuma',
        'endpoint_custom_api',
        'endpoint_webhook',
        'endpoint_email_imap',
        'smtp_host',
        'smtp_port',
        'smtp_encryption',
        'smtp_username',
        'smtp_password',
        'clear_smtp_password',
        'smtp_from_email',
        'smtp_from_name',
        'imap_host',
        'imap_port',
        'imap_encryption',
        'imap_username',
        'imap_password',
        'clear_imap_password',
        'imap_folder',
        'imap_poll_interval_minutes',
        'watchdog_enabled',
        'watchdog_url',
        'clear_watchdog_url',
        'watchdog_interval_minutes',
        'digest_enabled',
        'digest_send_time',
        'digest_timezone',
        'retention_pings_days',
        'retention_metrics_days',
        'retention_notification_logs_days',
        'retention_audit_logs_days',
    ];

    public function __construct(
        private AdminSettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private SessionService $sessionService,
        private TwigEnvironment $twig,
    ) {
    }

    public function show(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $snapshot = $this->settingsService->getMaskedSnapshot($actor, $this->getRemoteIp($request));

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['settings' => $this->serializeSnapshotForJson($snapshot)]);
        }

        return $this->renderPage($request, $response, 200, $actor, $session, $snapshot, [], $this->buildFlashFromQuery($request));
    }

    public function save(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, self::ALLOWED_SETTINGS_FIELDS);
        $ip = $this->getRemoteIp($request);

        try {
            $this->settingsService->save($actor, $input, $ip);
        } catch (AdminSettingsValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => $exception->getMessage(),
                    'errors' => $exception->getErrors(),
                ]);
            }

            // Eingaben (ohne Klartext-Secrets!) für die erneute Anzeige zusammenführen
            $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);
            $merged = $this->mergeNonSecretInput($snapshot, $input);

            return $this->renderPage($request, $response, 422, $actor, $session, $merged, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);

            return $this->json($response, 200, [
                'status' => 'saved',
                'settings' => $this->serializeSnapshotForJson($snapshot),
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/admin/settings?notice=saved');
    }

    public function testSmtp(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);
        $result = $this->settingsService->testSmtp($actor, $ip);

        if ($this->wantsJson($request)) {
            return $this->json($response, $result['ok'] ? 200 : 422, $result);
        }

        $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            $result['ok'] ? 200 : 422,
            $actor,
            $session,
            $snapshot,
            [],
            [['type' => $result['ok'] ? 'success' : 'danger', 'message' => $result['message']]],
        );
    }

    public function testImap(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);
        $result = $this->settingsService->testImap($actor, $ip);

        if ($this->wantsJson($request)) {
            return $this->json($response, $result['ok'] ? 200 : 422, $result);
        }

        $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            $result['ok'] ? 200 : 422,
            $actor,
            $session,
            $snapshot,
            [],
            [['type' => $result['ok'] ? 'success' : 'danger', 'message' => $result['message']]],
        );
    }

    public function testWatchdog(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);
        $result = $this->settingsService->testWatchdog($actor, $ip);

        if ($this->wantsJson($request)) {
            return $this->json($response, $result['ok'] ? 200 : 422, $result);
        }

        $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            $result['ok'] ? 200 : 422,
            $actor,
            $session,
            $snapshot,
            [],
            [['type' => $result['ok'] ? 'success' : 'danger', 'message' => $result['message']]],
        );
    }

    public function rotateCronToken(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $ip = $this->getRemoteIp($request);
        $newRawToken = $this->settingsService->rotateCronToken($actor, $ip);

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'rotated',
                'cron_token' => $newRawToken,
            ]);
        }

        $snapshot = $this->settingsService->getMaskedSnapshot($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $snapshot,
            [],
            [['type' => 'success', 'message' => 'Neuer Cron-Bearer-Token erzeugt. Bitte jetzt einmalig kopieren und bei cron-job.org hinterlegen.']],
            $newRawToken,
        );
    }

    /**
     * @param array<string, mixed> $snapshot
     * @param list<string> $formErrors
     * @param list<array{type: string, message: string}> $flashMessages
     */
    private function renderPage(
        ServerRequestInterface $request,
        ResponseInterface $response,
        int $statusCode,
        User $actor,
        UserSession $session,
        array $snapshot,
        array $formErrors,
        array $flashMessages,
        ?string $rotatedCronToken = null,
    ): ResponseInterface {
        $appName = is_string($snapshot['app_name'] ?? null) && trim($snapshot['app_name']) !== ''
            ? $snapshot['app_name']
            : 'Heartbeat Monitoring';

        $html = $this->twig->render('admin/settings.html.twig', [
            'app_name' => $appName,
            'current_user' => $actor,
            'current_path' => '/admin/settings',
            'csrf_token' => $this->getCsrfToken($request),
            'settings' => $snapshot,
            'form_errors' => $formErrors,
            'flash_messages' => $flashMessages,
            'rotated_cron_token' => $rotatedCronToken,
            'is_recently_authenticated' => $this->sessionService->isRecentlyAuthenticated($session),
            'common_timezones' => self::COMMON_TIMEZONES,
            'all_timezones' => DateTimeZone::listIdentifiers(),
            'placeholders' => [
                'watchdog_url' => 'https://hc-ping.com/00000000-0000-4000-8000-000000000000',
            ],
        ]);

        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, mixed> $snapshot
     * @param array<string, mixed> $input
     *
     * @return array<string, mixed>
     */
    private function mergeNonSecretInput(array $snapshot, array $input): array
    {
        $stringFields = [
            'app_name',
            'app_timezone',
            'session_idle_timeout_minutes',
            'session_absolute_timeout_hours',
            'session_max_concurrent',
            'security_ping_rate_limit',
            'security_max_ping_body_bytes',
            'smtp_host',
            'smtp_port',
            'smtp_encryption',
            'smtp_username',
            'smtp_from_email',
            'smtp_from_name',
            'imap_host',
            'imap_port',
            'imap_encryption',
            'imap_username',
            'imap_folder',
            'imap_poll_interval_minutes',
            'watchdog_interval_minutes',
            'digest_send_time',
            'digest_timezone',
            'retention_pings_days',
            'retention_metrics_days',
            'retention_notification_logs_days',
            'retention_audit_logs_days',
        ];
        foreach ($stringFields as $field) {
            if (array_key_exists($field, $input) && is_scalar($input[$field])) {
                $snapshot[$field] = (string) $input[$field];
            }
        }

        $boolFields = [
            'security_hibp_enabled',
            'endpoint_healthchecks',
            'endpoint_uptime_kuma',
            'endpoint_custom_api',
            'endpoint_webhook',
            'endpoint_email_imap',
            'watchdog_enabled',
            'digest_enabled',
        ];
        foreach ($boolFields as $field) {
            $val = $input[$field] ?? false;
            $snapshot[$field] = is_bool($val)
                ? $val
                : (is_string($val) && in_array(strtolower(trim($val)), ['1', 'true', 'yes', 'on'], true));
        }

        return $snapshot;
    }

    /**
     * @param array<string, mixed> $snapshot
     *
     * @return array<string, mixed>
     */
    private function serializeSnapshotForJson(array $snapshot): array
    {
        if (($snapshot['cron_last_run_at'] ?? null) instanceof \DateTimeImmutable) {
            $snapshot['cron_last_run_at'] = $snapshot['cron_last_run_at']->format('Y-m-d\TH:i:s\Z');
        }

        return $snapshot;
    }

    /**
     * @return list<array{type: string, message: string}>
     */
    private function buildFlashFromQuery(ServerRequestInterface $request): array
    {
        $query = $request->getQueryParams();
        $notice = is_string($query['notice'] ?? null) ? trim($query['notice']) : '';

        return match ($notice) {
            'saved' => [['type' => 'success', 'message' => 'Systemeinstellungen wurden sicher gespeichert.']],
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
