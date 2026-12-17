<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationException;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Backup\BackupException;
use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\CloudBackupOAuthService;
use App\Application\Service\Backup\CloudBackupService;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\CloudBackupProvider;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use App\Infrastructure\CloudBackup\CloudBackupException;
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
        private ?CloudBackupService $cloudBackupService = null,
        private ?CloudBackupOAuthService $cloudBackupOAuthService = null,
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
            $payload = ['backup' => $stats];
            if ($this->cloudBackupService !== null) {
                $payload['cloud_backup'] = [
                    'settings' => $this->cloudBackupService->getSettings(),
                    'targets' => $this->cloudBackupService->listTargets($actor, $this->getRemoteIp($request)),
                ];
            }

            return $this->json($response, 200, $payload);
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

    public function saveCloudSettings(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupService === null) {
            return $this->unauthorized($request, $response);
        }

        $input = $this->extractAllowed($request, [
            'cloud_backup_enabled',
            'cloud_backup_schedule',
            'cloud_backup_weekday',
            'cloud_backup_time',
            'cloud_backup_notify_on_failure',
            'cloud_backup_passphrase',
            'cloud_backup_passphrase_confirm',
        ]);
        $ip = $this->getRemoteIp($request);

        try {
            $this->cloudBackupService->saveSettings($actor, $input, $ip);
        } catch (BackupValidationException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['error' => $e->getMessage(), 'errors' => $e->getErrors()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: $e->getErrors());
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['ok' => true, 'settings' => $this->cloudBackupService->getSettings()]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $stats,
            cloudSuccess: 'Cloud-Backup-Einstellungen wurden gespeichert.',
        );
    }

    /**
     * @param array<string, string> $args
     */
    public function saveCloudTarget(ServerRequestInterface $request, ResponseInterface $response, array $args = []): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupService === null) {
            return $this->unauthorized($request, $response);
        }

        $targetId = isset($args['id']) && ctype_digit($args['id']) ? (int) $args['id'] : null;
        $input = $this->extractAllowed($request, [
            'name',
            'provider',
            'is_enabled',
            'retention_count',
            'client_id',
            'client_secret',
            'refresh_token',
            'folder_name',
            'folder_id',
            'folder_path',
            'endpoint',
            'region',
            'bucket',
            'prefix',
            'access_key_id',
            'secret_access_key',
            'url',
            'username',
            'password',
        ]);
        $ip = $this->getRemoteIp($request);

        try {
            $target = $this->cloudBackupService->saveTarget($actor, $targetId, $input, $ip);
        } catch (BackupValidationException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['error' => $e->getMessage(), 'errors' => $e->getErrors()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: $e->getErrors());
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, $targetId === null ? 201 : 200, [
                'ok' => true,
                'target_id' => $target->getId(),
            ]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $stats,
            cloudSuccess: sprintf('Cloud-Backup-Ziel „%s“ wurde gespeichert.', $target->getName()),
        );
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteCloudTarget(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupService === null) {
            return $this->unauthorized($request, $response);
        }

        $targetId = isset($args['id']) && ctype_digit($args['id']) ? (int) $args['id'] : 0;
        $ip = $this->getRemoteIp($request);

        try {
            $this->cloudBackupService->deleteTarget($actor, $targetId, $ip);
        } catch (BackupValidationException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 404, ['error' => $e->getMessage(), 'errors' => $e->getErrors()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 404, $actor, $session, $stats, cloudErrors: $e->getErrors());
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['ok' => true]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $stats,
            cloudSuccess: 'Cloud-Backup-Ziel wurde gelöscht.',
        );
    }

    /**
     * @param array<string, string> $args
     */
    public function testCloudTarget(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupService === null) {
            return $this->unauthorized($request, $response);
        }

        $targetId = isset($args['id']) && ctype_digit($args['id']) ? (int) $args['id'] : 0;
        $ip = $this->getRemoteIp($request);

        try {
            $message = $this->cloudBackupService->testTargetConnection($actor, $targetId, $ip);
        } catch (BackupValidationException|CloudBackupException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['ok' => false, 'error' => $e->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: [$e->getMessage()]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['ok' => true, 'message' => $message]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);

        return $this->renderPage($request, $response, 200, $actor, $session, $stats, cloudSuccess: $message);
    }

    public function runCloudBackup(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupService === null) {
            return $this->unauthorized($request, $response);
        }

        $ip = $this->getRemoteIp($request);

        try {
            $result = $this->cloudBackupService->runManualBackup($actor, $ip);
        } catch (BackupValidationException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['ok' => false, 'error' => $e->getMessage(), 'errors' => $e->getErrors()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: $e->getErrors());
        } catch (BackupException|CloudBackupException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 500, ['ok' => false, 'error' => $e->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 500, $actor, $session, $stats, cloudErrors: [$e->getMessage()]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'ok' => $result->failedTargets === 0,
                'filename' => $result->archiveFilename,
                'size_bytes' => $result->archiveBytes,
                'succeeded_targets' => $result->succeededTargets,
                'failed_targets' => $result->failedTargets,
                'deleted_old' => $result->deletedOldCount,
                'results' => $result->targetResults,
            ]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);
        if ($result->failedTargets > 0) {
            $errs = [];
            foreach ($result->targetResults as $tr) {
                if ($tr['status'] !== 'ok') {
                    $errs[] = sprintf('%s: %s', $tr['name'], $tr['message']);
                }
            }

            return $this->renderPage(
                $request,
                $response,
                200,
                $actor,
                $session,
                $stats,
                cloudErrors: $errs,
                cloudSuccess: $result->succeededTargets > 0
                    ? sprintf('Backup „%s“ teilweise erfolgreich (%d ok, %d fehlgeschlagen).', $result->archiveFilename, $result->succeededTargets, $result->failedTargets)
                    : null,
            );
        }

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $stats,
            cloudSuccess: sprintf(
                'Cloud-Backup „%s“ erfolgreich auf %d Ziel(e) hochgeladen (%d alte Backups entfernt).',
                $result->archiveFilename,
                $result->succeededTargets,
                $result->deletedOldCount,
            ),
        );
    }

    /**
     * @param array<string, string> $args
     */
    public function startCloudOAuth(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$actor instanceof User || !$session instanceof UserSession || $this->cloudBackupOAuthService === null) {
            return $this->unauthorized($request, $response);
        }

        $provider = CloudBackupProvider::tryFrom($args['provider'] ?? '');
        if (!$provider instanceof CloudBackupProvider || !$provider->supportsOAuth()) {
            return $this->json($response, 404, ['error' => 'Unbekannter OAuth2-Provider.']);
        }

        $input = $this->extractAllowed($request, ['target_id']);
        $targetId = is_numeric($input['target_id'] ?? null) ? (int) $input['target_id'] : 0;
        $ip = $this->getRemoteIp($request);
        $redirectUri = $this->buildOAuthRedirectUri($request, $provider);

        try {
            $authorizeUrl = $this->cloudBackupOAuthService->startAuthorization($actor, $targetId, $redirectUri, $ip);
        } catch (BackupValidationException|CloudBackupException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['ok' => false, 'error' => $e->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: [$e->getMessage()]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['ok' => true, 'authorize_url' => $authorizeUrl]);
        }

        // No-JS-Fallback (B-014): Kein 302 auf Form-Submit, da CSP `form-action 'self'` externe Redirects blockiert.
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME) ?? 'Heartbeat Monitoring';
        $html = $this->twig->render('admin/cloud_oauth_redirect.html.twig', [
            'app_name' => $appName,
            'current_user' => $actor,
            'current_path' => '/admin/backup',
            'provider_label' => $provider->shortLabel(),
            'authorize_url' => $authorizeUrl,
        ]);

        $response = $response
            ->withStatus(200)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, string> $args
     */
    public function handleCloudOAuthCallback(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $provider = CloudBackupProvider::tryFrom($args['provider'] ?? '');
        if (!$provider instanceof CloudBackupProvider || !$provider->supportsOAuth()) {
            return $this->json($response, 404, ['error' => 'Unbekannter OAuth2-Provider.']);
        }

        if ($this->cloudBackupOAuthService === null) {
            return $this->unauthorized($request, $response);
        }

        $query = $request->getQueryParams();
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);

        // SameSite=Strict-Hop (B-014): Bei Cross-Site-Redirect vom OAuth-Provider hält der Browser das Session-Cookie
        // beim ersten GET zurück. Eine Same-Site-Hop-Seite löst einen Same-Site-GET mit Cookie aus (ASVS V3.3.2).
        if (!$actor instanceof User || !$session instanceof UserSession) {
            $alreadyHopped = ($query['hop'] ?? null) === '1';
            if (!$alreadyHopped && !$this->wantsJson($request)) {
                $hopParams = ['hop' => '1'];
                foreach (['code', 'state', 'error', 'error_description'] as $allowedParam) {
                    if (is_string($query[$allowedParam] ?? null) && $query[$allowedParam] !== '') {
                        $hopParams[$allowedParam] = $query[$allowedParam];
                    }
                }
                $continueUrl = sprintf(
                    '/admin/backup/cloud/oauth/%s/callback?%s',
                    $provider->value,
                    http_build_query($hopParams),
                );
                $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME) ?? 'Heartbeat Monitoring';
                $html = $this->twig->render('admin/cloud_oauth_hop.html.twig', [
                    'app_name' => $appName,
                    'provider_label' => $provider->shortLabel(),
                    'continue_url' => $continueUrl,
                ]);

                $response = $response
                    ->withStatus(200)
                    ->withHeader('Content-Type', 'text/html; charset=UTF-8')
                    ->withHeader('Cache-Control', 'no-store');
                $response->getBody()->write($html);

                return $response;
            }

            return $this->unauthorized($request, $response);
        }

        if ($actor->mustSetupMfa()) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 403, ['error' => 'MFA-Einrichtung erforderlich.']);
            }

            return $response
                ->withStatus(302)
                ->withHeader('Location', '/mfa/setup')
                ->withHeader('Cache-Control', 'no-store');
        }

        try {
            $this->authorizationService->assertAdmin($actor, 'admin.backup.cloud.oauth_callback', $this->getRemoteIp($request));
        } catch (AuthorizationException) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 403, ['error' => 'Zugriff verweigert.']);
            }

            $response = $response
                ->withStatus(403)
                ->withHeader('Content-Type', 'text/plain; charset=UTF-8')
                ->withHeader('Cache-Control', 'no-store');
            $response->getBody()->write('Zugriff verweigert.');

            return $response;
        }

        if (!$this->sessionService->isRecentlyAuthenticated($session)) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 403, ['error' => 'Erneute Authentifizierung erforderlich.'])
                    ->withHeader('X-Reauth-Required', '1');
            }

            return $response
                ->withStatus(302)
                ->withHeader('Location', '/reauth?return=' . rawurlencode('/admin/backup'))
                ->withHeader('X-Reauth-Required', '1')
                ->withHeader('Cache-Control', 'no-store');
        }

        $code = is_string($query['code'] ?? null) ? $query['code'] : null;
        $state = is_string($query['state'] ?? null) ? $query['state'] : null;
        $oauthError = is_string($query['error'] ?? null) ? $query['error'] : null;
        $oauthErrorDescription = is_string($query['error_description'] ?? null) ? $query['error_description'] : null;
        $ip = $this->getRemoteIp($request);
        $redirectUri = $this->buildOAuthRedirectUri($request, $provider);

        try {
            $target = $this->cloudBackupOAuthService->handleCallback(
                actor: $actor,
                provider: $provider,
                code: $code,
                state: $state,
                oauthError: $oauthError,
                redirectUri: $redirectUri,
                ipAddress: $ip,
                oauthErrorDescription: $oauthErrorDescription,
            );
        } catch (CloudBackupException $e) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, ['ok' => false, 'error' => $e->getMessage()]);
            }

            $stats = $this->backupService->getOverviewStats($actor, $ip);

            return $this->renderPage($request, $response, 422, $actor, $session, $stats, cloudErrors: [$e->getMessage()]);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['ok' => true, 'target_id' => $target->getId()]);
        }

        $stats = $this->backupService->getOverviewStats($actor, $ip);

        return $this->renderPage(
            $request,
            $response,
            200,
            $actor,
            $session,
            $stats,
            cloudSuccess: sprintf('%s-Konto erfolgreich mit Ziel „%s“ verbunden.', $provider->shortLabel(), $target->getName()),
        );
    }

    /**
     * @param array<string, mixed> $stats
     * @param list<string> $exportErrors
     * @param list<string> $sqlErrors
     * @param list<string> $restoreErrors
     * @param list<string> $cloudErrors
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
        array $cloudErrors = [],
        ?string $cloudSuccess = null,
    ): ResponseInterface {
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME) ?? 'Heartbeat Monitoring';
        $ip = $this->getRemoteIp($request);
        $cloudSettings = $this->cloudBackupService?->getSettings();
        $cloudTargets = $this->cloudBackupService !== null
            ? $this->cloudBackupService->listTargets($actor, $ip)
            : [];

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
            'cloud_settings' => $cloudSettings,
            'cloud_targets' => $cloudTargets,
            'cloud_errors' => $cloudErrors,
            'cloud_success' => $cloudSuccess,
            'cloud_oauth_redirect_google' => $this->buildOAuthRedirectUri($request, CloudBackupProvider::GoogleDrive),
            'cloud_oauth_redirect_dropbox' => $this->buildOAuthRedirectUri($request, CloudBackupProvider::Dropbox),
        ]);

        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    private function buildOAuthRedirectUri(ServerRequestInterface $request, CloudBackupProvider $provider): string
    {
        $uri = $request->getUri();
        $host = $uri->getHost();
        if ($host === '') {
            $host = 'localhost';
        }
        $port = $uri->getPort();
        $isLocal = in_array(strtolower($host), ['localhost', '127.0.0.1'], true);
        $scheme = $isLocal && $uri->getScheme() === 'http' ? 'http' : 'https';
        $portPart = ($port !== null && !($scheme === 'https' && $port === 443) && !($scheme === 'http' && $port === 80))
            ? ':' . (string) $port
            : '';

        return sprintf('%s://%s%s/admin/backup/cloud/oauth/%s/callback', $scheme, $host, $portPart, $provider->value);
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
