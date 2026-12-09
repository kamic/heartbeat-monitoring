<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Backup\BackupException;
use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\SessionService;
use App\Application\Service\Setup\SetupAlreadyCompletedException;
use App\Application\Service\Setup\SetupService;
use App\Application\Service\Setup\SetupValidationException;
use App\Config\BootstrapConfig;
use App\Http\CookieHelper;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;
use Slim\Exception\HttpNotFoundException;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für den Erst-Setup-Assistenten (`/setup`, T2.3) inkl. Host-Umzugs-Restore (`/setup/restore`, T6.7).
 *
 * Sperrt sich dauerhaft mit HTTP 404, sobald mindestens ein Benutzer existiert.
 */
final readonly class SetupController
{
    private const int UPLOAD_READ_CHUNK_BYTES = 65_536;

    public function __construct(
        private SetupService $setupService,
        private RestoreService $restoreService,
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
            'restore_errors' => [],
            'form' => [
                'username' => '',
                'email' => '',
                'app_name' => 'Heartbeat Monitoring',
            ],
            'backup_max_upload_mb' => intdiv(BackupSchemaDefinition::MAX_UPLOAD_BYTES, 1_048_576),
            'backup_extension' => BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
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
                'restore_errors' => [],
                'form' => [
                    'username' => trim($username),
                    'email' => trim($email),
                    'app_name' => trim($appName) !== '' ? trim($appName) : 'Heartbeat Monitoring',
                ],
                'backup_max_upload_mb' => intdiv(BackupSchemaDefinition::MAX_UPLOAD_BYTES, 1_048_576),
                'backup_extension' => BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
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

    /**
     * Stellt ein verschlüsseltes `.hbbak`-Archiv auf einem frischen Host wieder her (`/setup/restore`, T6.7).
     *
     * Sperrt sich dauerhaft mit HTTP 404, sobald mindestens ein Benutzer existiert.
     */
    public function restore(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        if ($this->setupService->isSetupCompleted()) {
            throw new HttpNotFoundException($request);
        }

        $rawBody = $request->getParsedBody();
        /** @var array<string, mixed> $bodyArray */
        $bodyArray = is_array($rawBody) ? $rawBody : [];

        $input = $this->authorizationService->filterAllowedInputFields($bodyArray, [
            'backup_password',
            'generate_new_master_key',
        ]);

        $backupPassword = is_string($input['backup_password'] ?? null) ? $input['backup_password'] : '';
        $rawGenerate = $input['generate_new_master_key'] ?? false;
        $generateNewMasterKey = is_bool($rawGenerate)
            ? $rawGenerate
            : (is_string($rawGenerate) && in_array(strtolower(trim($rawGenerate)), ['1', 'true', 'yes', 'on'], true));

        $serverParams = $request->getServerParams();
        $ipAddress = is_string($serverParams['REMOTE_ADDR'] ?? null) ? $serverParams['REMOTE_ADDR'] : '127.0.0.1';

        $envReport = $this->setupService->checkEnvironment();
        $envErrors = [];
        foreach ($envReport->items as $item) {
            if ($item->id === 'app_master_key' && $generateNewMasterKey) {
                continue;
            }
            if ($item->required && !$item->passed) {
                $envErrors[] = $item->label . ': ' . $item->details;
            }
        }

        $uploaded = $this->extractUploadedArchive($request);
        if ($uploaded['error'] !== null) {
            $envErrors[] = $uploaded['error'];
        }

        if ($envErrors !== []) {
            return $this->renderRestoreValidationError($request, $response, $envErrors);
        }

        try {
            $result = $this->restoreService->restoreDuringSetup(
                archiveBytes: $uploaded['bytes'],
                originalFilename: $uploaded['filename'],
                backupPassword: $backupPassword,
                generateNewMasterKey: $generateNewMasterKey,
                ipAddress: $ipAddress,
            );
        } catch (SetupAlreadyCompletedException) {
            throw new HttpNotFoundException($request);
        } catch (BackupValidationException $exception) {
            return $this->renderRestoreValidationError($request, $response, $exception->getErrors());
        } catch (BackupException $exception) {
            return $this->renderRestoreValidationError($request, $response, [$exception->getMessage()]);
        }

        if ($this->wantsJson($request)) {
            $payload = [
                'status' => 'restored',
                'schema_version' => $result->schemaVersion,
                'backup_created_at' => $result->backupCreatedAt,
                'restored_users' => $result->restoredUserCount,
                'restored_locations' => $result->restoredLocationCount,
                'restored_devices' => $result->restoredDeviceCount,
                're_encrypted_settings' => $result->reEncryptedSettingsCount,
                're_encrypted_totp' => $result->reEncryptedTotpCount,
                're_encrypted_channels' => $result->reEncryptedChannelsCount,
                'generated_new_master_key' => $result->generatedMasterKeyHex !== null,
            ];
            if ($result->generatedMasterKeyHex !== null) {
                $payload['new_app_master_key'] = $result->generatedMasterKeyHex;
            }

            return $this->jsonResponse($response, 201, $payload);
        }

        $html = $this->twig->render('setup/restore_complete.html.twig', [
            'result' => $result,
            'cron_endpoint' => 'https://' . $this->config->pingHost . '/cron/run',
            'ui_host' => $this->config->uiHost,
        ]);

        $response = $response
            ->withStatus(201)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param list<string> $errors
     */
    private function renderRestoreValidationError(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $errors,
    ): ResponseInterface {
        if ($this->wantsJson($request)) {
            return $this->jsonResponse($response, 422, [
                'error' => $errors[0] ?? 'Wiederherstellung fehlgeschlagen.',
                'errors' => $errors,
            ]);
        }

        $envReport = $this->setupService->checkEnvironment();
        $html = $this->twig->render('setup/index.html.twig', [
            'csrf_token' => $this->getCsrfToken($request),
            'checks' => $envReport->items,
            'environment_ok' => $envReport->allRequiredPassed(),
            'errors' => [],
            'restore_errors' => $errors,
            'form' => [
                'username' => '',
                'email' => '',
                'app_name' => 'Heartbeat Monitoring',
            ],
            'backup_max_upload_mb' => intdiv(BackupSchemaDefinition::MAX_UPLOAD_BYTES, 1_048_576),
            'backup_extension' => BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
        ]);

        $response = $response
            ->withStatus(422)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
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
            return ['bytes' => '', 'filename' => '', 'error' => 'Die hochgeladene Datei überschreitet das maximal zulässige Limit von 50 MiB.'];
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
