<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Backup\BackupException;
use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;
use Twig\Environment as TwigEnvironment;

/**
 * Admin-exklusiver HTTP-Controller für Pure-PHP-Backup & -Restore (`/admin/backup`, T6.7).
 *
 * Sicherheitskontrollen:
 * - Hinter `RequireAuthMiddleware` + `RequireAdminMiddleware` (Viewer -> 403, ASVS V8.2.1)
 * - Export, SQL-Export und Restore zusätzlich hinter `RequireRecentAuthMiddleware` (ASVS V7.5.1)
 * - RFC-6266 Download-Header, `X-Content-Type-Options: nosniff` & `Cache-Control: no-store` (ASVS V5.4.1 / V5.4.2)
 * - Hochgeladene Dateien werden streaming-begrenzt (max. 50 MiB) im Speicher geprüft und niemals auf Disk/public/ abgelegt (ASVS V5.2.1–V5.3.2)
 */
final readonly class AdminBackupController
{
    private const int UPLOAD_READ_CHUNK_BYTES = 65_536;

    public function __construct(
        private BackupService $backupService,
        private RestoreService $restoreService,
        private SettingsService $settingsService,
        private SessionService $sessionService,
        private AuthorizationService $authorizationService,
        private CookieHelper $cookieHelper,
        private TwigEnvironment $twig,
    ) {
    }

    public function show(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->unauthorized($request, $response);
        }

        $stats = $this->backupService->getOverviewStats($actor, $this->getRemoteIp($request));
        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['backup' => $stats]);
        }

        return $this->renderPage($request, $response, 200, $actor, $session, $stats);
    }

    public function exportEncrypted(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->unauthorized($request, $response);
        }

        $input = $this->extractAllowed($request, ['backup_password', 'backup_password_confirm']);
        $password = is_string($input['backup_password'] ?? null) ? $input['backup_password'] : '';
        $passwordConfirm = is_string($input['backup_password_confirm'] ?? null) ? $input['backup_password_confirm'] : '';
        $ip = $this->getRemoteIp($request);

        try {
            $archive = $this->backupService->createEncryptedBackup(
                actor: $actor,
                backupPassword: $password,
                backupPasswordConfirm: $passwordConfirm,
                ipAddress: $ip,
            );
        } catch (BackupValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => $exception->getMessage(),
                    'errors' => $exception->getErrors(),
                ]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, exportErrors: $exception->getErrors());
        } catch (BackupException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 500, ['error' => $exception->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 500, $actor, $session, $stats, exportErrors: [$exception->getMessage()]);
        }

        $response = $response
            ->withStatus(200)
            ->withHeader('Content-Type', $archive->contentType)
            ->withHeader('Content-Disposition', $archive->contentDisposition)
            ->withHeader('Content-Length', (string) $archive->sizeBytes)
            ->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($archive->content);

        return $response;
    }

    public function exportSql(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->unauthorized($request, $response);
        }

        $input = $this->extractAllowed($request, ['confirm_unencrypted_sql']);
        $rawConfirm = $input['confirm_unencrypted_sql'] ?? false;
        $confirmed = is_bool($rawConfirm)
            ? $rawConfirm
            : (is_string($rawConfirm) && in_array(strtolower(trim($rawConfirm)), ['1', 'true', 'yes', 'on'], true));
        $ip = $this->getRemoteIp($request);

        try {
            $export = $this->backupService->createSqlExport(
                actor: $actor,
                confirmedWarning: $confirmed,
                ipAddress: $ip,
            );
        } catch (BackupValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => $exception->getMessage(),
                    'errors' => $exception->getErrors(),
                ]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, sqlErrors: $exception->getErrors());
        }

        $response = $response
            ->withStatus(200)
            ->withHeader('Content-Type', $export->contentType)
            ->withHeader('Content-Disposition', $export->contentDisposition)
            ->withHeader('Content-Length', (string) $export->sizeBytes)
            ->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($export->content);

        return $response;
    }

    public function restore(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession) {
            return $this->unauthorized($request, $response);
        }

        $input = $this->extractAllowed($request, ['restore_password', 'confirm_overwrite']);
        $password = is_string($input['restore_password'] ?? null) ? $input['restore_password'] : '';
        $rawConfirm = $input['confirm_overwrite'] ?? false;
        $confirmed = is_bool($rawConfirm)
            ? $rawConfirm
            : (is_string($rawConfirm) && in_array(strtolower(trim($rawConfirm)), ['1', 'true', 'yes', 'on'], true));
        $ip = $this->getRemoteIp($request);

        $errors = [];
        if (!$confirmed) {
            $errors[] = 'Bitte bestätige, dass die aktuelle Datenbank vollständig durch das Backup ersetzt werden darf.';
        }

        $uploaded = $this->extractUploadedArchive($request);
        if ($uploaded['error'] !== null) {
            $errors[] = $uploaded['error'];
        }

        if ($errors !== []) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['error' => $errors[0], 'errors' => $errors]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, restoreErrors: $errors);
        }

        try {
            $result = $this->restoreService->restoreFromAdmin(
                actor: $actor,
                archiveBytes: $uploaded['bytes'],
                originalFilename: $uploaded['filename'],
                backupPassword: $password,
                ipAddress: $ip,
            );
        } catch (BackupValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => $exception->getMessage(),
                    'errors' => $exception->getErrors(),
                ]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, restoreErrors: $exception->getErrors());
        } catch (BackupException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['error' => $exception->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, restoreErrors: [$exception->getMessage()]);
        }

        // Alle Sessions wurden durch den Restore geleert -> saubere Browser-Cookie-Abmeldung (ASVS V14.3.1)
        $response = $this->cookieHelper->attachLogoutHeaders($response);

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'status' => 'restored',
                'schema_version' => $result->schemaVersion,
                'backup_created_at' => $result->backupCreatedAt,
                'restored_users' => $result->restoredUserCount,
                'restored_locations' => $result->restoredLocationCount,
                'restored_devices' => $result->restoredDeviceCount,
                're_encrypted_settings' => $result->reEncryptedSettingsCount,
                're_encrypted_totp' => $result->reEncryptedTotpCount,
                're_encrypted_channels' => $result->reEncryptedChannelsCount,
                'relogin_required' => true,
            ]);
        }

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME) ?? 'Heartbeat Monitoring';
        $html = $this->twig->render('admin/backup_restored.html.twig', [
            'app_name' => $appName,
            'result' => $result,
        ]);

        $response = $response
            ->withStatus(200)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, mixed> $stats
     * @param list<string> $exportErrors
     * @param list<string> $sqlErrors
     * @param list<string> $restoreErrors
     */
    private function renderPage(
        ServerRequestInterface $request,
        ResponseInterface $response,
        int $statusCode,
        User $actor,
        UserSession $session,
        array $stats,
        array $exportErrors = [],
        array $sqlErrors = [],
        array $restoreErrors = [],
    ): ResponseInterface {
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME) ?? 'Heartbeat Monitoring';

        $html = $this->twig->render('admin/backup.html.twig', [
            'app_name' => $appName,
            'current_user' => $actor,
            'current_path' => '/admin/backup',
            'csrf_token' => $this->getCsrfToken($request),
            'stats' => $stats,
            'is_recently_authenticated' => $this->sessionService->isRecentlyAuthenticated($session),
            'export_errors' => $exportErrors,
            'sql_errors' => $sqlErrors,
            'restore_errors' => $restoreErrors,
        ]);

        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * Liest die hochgeladene Backup-Datei streaming-begrenzt (max. 50 MiB) ohne Disk-Speicherung.
     *
     * @return array{bytes: string, filename: string, error: ?string}
     */
    private function extractUploadedArchive(ServerRequestInterface $request): array
    {
        $files = $request->getUploadedFiles();
        $file = $files['backup_file'] ?? null;

        if (!$file instanceof UploadedFileInterface) {
            return ['bytes' => '', 'filename' => '', 'error' => 'Bitte eine verschlüsselte .hbbak-Backup-Datei auswählen.'];
        }

        $uploadError = $file->getError();
        if ($uploadError === UPLOAD_ERR_NO_FILE) {
            return ['bytes' => '', 'filename' => '', 'error' => 'Bitte eine verschlüsselte .hbbak-Backup-Datei auswählen.'];
        }
        if ($uploadError === UPLOAD_ERR_INI_SIZE || $uploadError === UPLOAD_ERR_FORM_SIZE) {
            return ['bytes' => '', 'filename' => '', 'error' => 'Die hochgeladene Datei überschreitet das maximal zulässige Upload-Limit von 50 MiB.'];
        }
        if ($uploadError !== UPLOAD_ERR_OK) {
            return ['bytes' => '', 'filename' => '', 'error' => 'Der Datei-Upload ist fehlgeschlagen. Bitte erneut versuchen.'];
        }

        $size = $file->getSize();
        if ($size !== null && $size > BackupSchemaDefinition::MAX_UPLOAD_BYTES) {
            return ['bytes' => '', 'filename' => '', 'error' => 'Die hochgeladene Backup-Datei überschreitet das Limit von 50 MiB.'];
        }

        $filename = $file->getClientFilename() ?? '';
        $stream = $file->getStream();
        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $buffer = '';
        $maxBytes = BackupSchemaDefinition::MAX_UPLOAD_BYTES;
        while (!$stream->eof()) {
            $chunk = $stream->read(self::UPLOAD_READ_CHUNK_BYTES);
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
            if (strlen($buffer) > $maxBytes) {
                return ['bytes' => '', 'filename' => $filename, 'error' => 'Die hochgeladene Backup-Datei überschreitet das Limit von 50 MiB.'];
            }
        }

        return ['bytes' => $buffer, 'filename' => $filename, 'error' => null];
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

    private function unauthorized(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $this->wantsJson($request)
            ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
            : $response->withStatus(302)->withHeader('Location', '/login');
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
