<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SettingsService;
use App\Application\Service\System\ComponentUpdateCheckService;
use App\Application\Service\System\ComponentUpdateValidationException;
use App\Application\Service\System\UpdateCheckRateLimitedException;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Twig\Environment as TwigEnvironment;

/**
 * Admin-exklusiver HTTP-Controller für Komponenten-Update- & CVE-Erinnerungen (ADR-14, T5.6 + HTML-UI in T6.5).
 *
 * Geschützt durch `RequireAuthMiddleware` + `RequireAdminMiddleware` (Viewer erhalten 403, ASVS V8.2.1 / V13.4.5).
 * Liefert bei Browser-Anfragen (`Accept: text/html`) die vollständige HTML-Ansicht inkl. PRG,
 * bleibt aber für API-Aufrufe ohne `text/html` zu 100 % JSON-abwärtskompatibel.
 */
final readonly class AdminSystemUpdateController
{
    public function __construct(
        private ComponentUpdateCheckService $updateCheckService,
        private SettingsService $settingsService,
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
    }

    public function listUpdates(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsHtml($request)
                ? $response->withStatus(302)->withHeader('Location', '/login')
                : $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $payload = $this->updateCheckService->listUpdatesForAdmin($actor, $this->getRemoteIp($request));

        if ($this->wantsHtml($request)) {
            return $this->renderPage($request, $response, 200, $actor, $payload, [], $this->buildFlashFromQuery($request));
        }

        return $this->json($response, 200, $payload);
    }

    public function checkNow(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsHtml($request)
                ? $response->withStatus(302)->withHeader('Location', '/login')
                : $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $report = $this->updateCheckService->checkNowForAdmin($actor, $ip);
        } catch (UpdateCheckRateLimitedException $exception) {
            $rateLimitedResponse = $response->withHeader('Retry-After', (string) $exception->retryAfterSeconds);

            if ($this->wantsHtml($request)) {
                $current = $this->updateCheckService->listUpdatesForAdmin($actor, $ip);

                return $this->renderPage(
                    $request,
                    $rateLimitedResponse,
                    429,
                    $actor,
                    $current,
                    [],
                    [['type' => 'warning', 'message' => $exception->getMessage()]],
                );
            }

            return $this->json(
                $rateLimitedResponse,
                429,
                [
                    'error' => $exception->getMessage(),
                    'retry_after_seconds' => $exception->retryAfterSeconds,
                    'status' => 429,
                ],
            );
        }

        $current = $this->updateCheckService->listUpdatesForAdmin($actor, $ip);

        if ($this->wantsHtml($request)) {
            $flashType = $report->hasTotalFailure() ? 'warning' : 'success';
            $flashMsg = $report->hasTotalFailure()
                ? 'Update-Prüfung konnte externe Quellen derzeit nicht erreichen (bestehende Stände bleiben erhalten).'
                : sprintf(
                    'Update-Prüfung abgeschlossen: %d reguläre Updates, %d Sicherheitsmeldungen (CVEs), %d behoben.',
                    $report->updatesFound,
                    $report->cvesFound,
                    $report->resolvedCount,
                );

            return $this->renderPage(
                $request,
                $response,
                200,
                $actor,
                $current,
                [],
                [['type' => $flashType, 'message' => $flashMsg]],
            );
        }

        return $this->json($response, 200, [
            'check' => [
                'executed' => $report->executed,
                'checked_sources' => $report->checkedSources,
                'failed_sources' => $report->failedSources,
                'updates_found' => $report->updatesFound,
                'cves_found' => $report->cvesFound,
                'cve_alerts_sent' => $report->cveAlertsSent,
                'resolved_count' => $report->resolvedCount,
                'total_failure' => $report->hasTotalFailure(),
            ],
            'settings' => $current['settings'],
            'summary' => $current['summary'],
            'updates' => $current['updates'],
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function acknowledge(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsHtml($request)
                ? $response->withStatus(302)->withHeader('Location', '/login')
                : $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $updateId = $this->parseId($args['id'] ?? '');
        if ($updateId === null) {
            return $this->wantsHtml($request)
                ? $response->withStatus(303)->withHeader('Location', '/admin/system-updates')
                : $this->json($response, 400, ['error' => 'Ungültige Update-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['action', 'snooze_days']);
        $action = is_string($input['action'] ?? null) && trim($input['action']) !== ''
            ? $input['action']
            : 'acknowledge';
        $snoozeDays = $this->parseOptionalInt($input['snooze_days'] ?? null);
        $ip = $this->getRemoteIp($request);

        try {
            $updated = $this->updateCheckService->acknowledgeForAdmin(
                actor: $actor,
                updateId: $updateId,
                action: $action,
                snoozeDays: $snoozeDays,
                ipAddress: $ip,
            );
        } catch (ComponentUpdateValidationException $exception) {
            $errors = $exception->getErrors();
            $status = isset($errors['id']) ? 404 : 422;

            if ($this->wantsHtml($request)) {
                $current = $this->updateCheckService->listUpdatesForAdmin($actor, $ip);

                return $this->renderPage($request, $response, $status, $actor, $current, array_values($errors), []);
            }

            return $this->json($response, $status, [
                'error' => $exception->getMessage(),
                'errors' => $errors,
                'status' => $status,
            ]);
        }

        if ($this->wantsHtml($request)) {
            $notice = match (strtolower(trim($action))) {
                'snooze' => 'snoozed',
                'reset' => 'reset',
                default => 'acknowledged',
            };

            return $response->withStatus(303)->withHeader('Location', '/admin/system-updates?notice=' . $notice);
        }

        return $this->json($response, 200, [
            'update' => $this->updateCheckService->serializeUpdate($updated),
        ]);
    }

    public function updateSettings(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->wantsHtml($request)
                ? $response->withStatus(302)->withHeader('Location', '/login')
                : $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $input = $this->extractAllowed($request, ['enabled', 'notify_minor', 'notify_major', 'cve_reminder_days']);
        $enabled = $this->toBool($input['enabled'] ?? true);
        $notifyMinor = $this->toBool($input['notify_minor'] ?? true);
        $notifyMajor = $this->toBool($input['notify_major'] ?? true);
        $cveReminderDays = $this->parseOptionalInt($input['cve_reminder_days'] ?? null)
            ?? ComponentUpdateCheckService::DEFAULT_CVE_REMINDER_DAYS;
        $ip = $this->getRemoteIp($request);

        try {
            $settings = $this->updateCheckService->updateSettingsForAdmin(
                actor: $actor,
                enabled: $enabled,
                notifyMinor: $notifyMinor,
                notifyMajor: $notifyMajor,
                cveReminderDays: $cveReminderDays,
                ipAddress: $ip,
            );
        } catch (ComponentUpdateValidationException $exception) {
            if ($this->wantsHtml($request)) {
                $current = $this->updateCheckService->listUpdatesForAdmin($actor, $ip);

                return $this->renderPage($request, $response, 422, $actor, $current, array_values($exception->getErrors()), []);
            }

            return $this->json($response, 422, [
                'error' => $exception->getMessage(),
                'errors' => $exception->getErrors(),
                'status' => 422,
            ]);
        }

        if ($this->wantsHtml($request)) {
            return $response->withStatus(303)->withHeader('Location', '/admin/system-updates?notice=settings_saved');
        }

        return $this->json($response, 200, ['settings' => $settings]);
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $formErrors
     * @param list<array{type: string, message: string}> $flashMessages
     */
    private function renderPage(
        ServerRequestInterface $request,
        ResponseInterface $response,
        int $statusCode,
        User $actor,
        array $payload,
        array $formErrors,
        array $flashMessages,
    ): ResponseInterface {
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $displayTimezone = $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna';

        $html = $this->twig->render('admin/system_updates.html.twig', [
            'app_name' => $appName,
            'display_timezone' => $displayTimezone,
            'current_user' => $actor,
            'current_path' => '/admin/system-updates',
            'csrf_token' => $this->getCsrfToken($request),
            'php_version' => PHP_VERSION,
            'settings' => $payload['settings'] ?? [],
            'summary' => $payload['summary'] ?? [],
            'updates' => $payload['updates'] ?? [],
            'form_errors' => $formErrors,
            'flash_messages' => $flashMessages,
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
            'settings_saved' => [['type' => 'success', 'message' => 'Update- & CVE-Benachrichtigungseinstellungen wurden gespeichert.']],
            'acknowledged' => [['type' => 'success', 'message' => 'Version wurde quittiert und bis zur nächsten neuen Version stummgeschaltet.']],
            'snoozed' => [['type' => 'success', 'message' => 'Erinnerung wurde erfolgreich zurückgestellt (Snooze).']],
            'reset' => [['type' => 'info', 'message' => 'Quittierung/Snooze wurde zurückgesetzt – Eintrag wird wieder aktiv angezeigt.']],
            default => [],
        };
    }

    private function wantsHtml(ServerRequestInterface $request): bool
    {
        return str_contains(strtolower($request->getHeaderLine('Accept')), 'text/html');
    }

    private function getCsrfToken(ServerRequestInterface $request): string
    {
        $token = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        return is_string($token) ? $token : '';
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
        return preg_match('/^\d+$/', $raw) === 1 ? (int) $raw : null;
    }

    private function parseOptionalInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^-?\d+$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        return null;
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
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
