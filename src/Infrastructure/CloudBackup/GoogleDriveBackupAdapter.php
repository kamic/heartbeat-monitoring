<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use App\Domain\Enum\CloudBackupProvider;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

/**
 * Google-Drive-Speicheradapter (OAuth2 Refresh Token, Scope `drive.file`, E-017).
 *
 * Nutzt ausschließlich die offizielle Google OAuth2- & Drive-v3-REST-API über
 * `SafeHttpClientInterface` mit strikter Host-Allowlist (`oauth2.googleapis.com`,
 * `www.googleapis.com`, ASVS V13.2.4).
 */
final readonly class GoogleDriveBackupAdapter implements CloudBackupStorageAdapterInterface
{
    public const string OAUTH_SCOPE = 'https://www.googleapis.com/auth/drive.file';
    public const string OAUTH_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
    public const string OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';

    private const string DRIVE_FILES_URL = 'https://www.googleapis.com/drive/v3/files';
    private const string DRIVE_UPLOAD_URL = 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,size,modifiedTime';
    private const string DRIVE_FOLDER_MIME_TYPE = 'application/vnd.google-apps.folder';

    /** @var list<string> */
    private const array ALLOWED_HOSTS = ['oauth2.googleapis.com', 'www.googleapis.com'];

    private const int UPLOAD_TIMEOUT_SECONDS = 15;

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getProvider(): CloudBackupProvider
    {
        return CloudBackupProvider::GoogleDrive;
    }

    public function testConnection(array $config): string
    {
        $accessToken = $this->fetchAccessToken($config);
        $folderId = $this->extractFolderId($config);
        $folderName = $this->extractFolderName($config);

        if ($folderId !== null) {
            $url = self::DRIVE_FILES_URL . '/' . rawurlencode($folderId) . '?fields=id,name,mimeType,trashed';
            try {
                $response = $this->httpClient->request(
                    method: 'GET',
                    url: $url,
                    headers: ['Authorization' => 'Bearer ' . $accessToken],
                    allowedHosts: self::ALLOWED_HOSTS,
                    connectTimeoutSeconds: 4,
                    timeoutSeconds: 10,
                );
            } catch (SafeHttpException $e) {
                throw new CloudBackupException('Google Drive Verbindung fehlgeschlagen: ' . $e->getMessage(), 0, $e);
            }

            if ($response->statusCode !== 200) {
                if ($response->statusCode === 404) {
                    throw new CloudBackupException(
                        'Google Drive Zielordner nicht erreichbar (HTTP 404). Hinweis: Mit dem Minimal-Scope drive.file sind nur von dieser App erstellte Ordner sichtbar – Zielordner-ID leeren und stattdessen einen Zielordner-Namen angeben.',
                    );
                }

                throw new CloudBackupException(sprintf(
                    'Google Drive Zielordner nicht erreichbar (HTTP %d). Prüfe Ordner-ID und OAuth2-Berechtigung.',
                    $response->statusCode,
                ));
            }

            $data = $this->decodeJson($response->body, 'Google Drive Ordner-Antwort');
            if (($data['trashed'] ?? false) === true) {
                throw new CloudBackupException('Der angegebene Google-Drive-Zielordner befindet sich im Papierkorb.');
            }
            $resolvedName = is_string($data['name'] ?? null) ? $data['name'] : $folderId;

            return sprintf('Verbindung zu Google Drive erfolgreich (Ordner: %s).', $resolvedName);
        }

        if ($folderName !== null) {
            $resolved = $this->findOrCreateFolder($accessToken, $folderName, createIfMissing: true);
            if ($resolved === null) {
                throw new CloudBackupException('Google Drive Zielordner konnte nicht aufgelöst werden.');
            }

            return sprintf(
                'Verbindung zu Google Drive erfolgreich (Ordner: %s, ID: %s).',
                $resolved['name'],
                $resolved['id'],
            );
        }

        // Ohne Ordner-ID/Ordnername: minimaler Zugriffstest über files.list (pageSize=1)
        $url = self::DRIVE_FILES_URL . '?pageSize=1&fields=files(id)';
        try {
            $response = $this->httpClient->request(
                method: 'GET',
                url: $url,
                headers: ['Authorization' => 'Bearer ' . $accessToken],
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Verbindung fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Google Drive API-Test fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        return 'Verbindung zu Google Drive erfolgreich (Stammordner).';
    }

    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile
    {
        $safeFilename = $this->sanitizeBackupFilename($filename);
        $accessToken = $this->fetchAccessToken($config);
        $folderId = $this->resolveFolderId($config, $accessToken, createIfMissing: true);

        $metadata = ['name' => $safeFilename];
        if ($folderId !== null) {
            $metadata['parents'] = [$folderId];
        }

        try {
            $metadataJson = json_encode($metadata, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new CloudBackupException('Google Drive Metadaten konnten nicht serialisiert werden.', 0, $e);
        }

        $boundary = 'hb_' . bin2hex(random_bytes(16));
        $body = "--{$boundary}\r\n"
            . "Content-Type: application/json; charset=UTF-8\r\n\r\n"
            . $metadataJson . "\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: application/octet-stream\r\n\r\n"
            . $binaryContent . "\r\n"
            . "--{$boundary}--\r\n";

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::DRIVE_UPLOAD_URL,
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                    'Content-Type' => 'multipart/related; boundary=' . $boundary,
                ],
                body: $body,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 5,
                timeoutSeconds: self::UPLOAD_TIMEOUT_SECONDS,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Upload fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode < 200 || $response->statusCode >= 300) {
            throw new CloudBackupException(sprintf(
                'Google Drive Upload abgelehnt (HTTP %d).',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Google Drive Upload-Antwort');
        $remoteId = is_string($data['id'] ?? null) ? $data['id'] : '';
        if ($remoteId === '') {
            throw new CloudBackupException('Google Drive Upload lieferte keine Datei-ID zurück.');
        }

        $modifiedAt = $this->parseDateTime(is_string($data['modifiedTime'] ?? null) ? $data['modifiedTime'] : null);
        $size = is_numeric($data['size'] ?? null) ? (int) $data['size'] : strlen($binaryContent);

        return new CloudBackupFile(
            remoteId: $remoteId,
            filename: $safeFilename,
            sizeBytes: $size,
            modifiedAtUtc: $modifiedAt,
        );
    }

    public function listBackups(array $config): array
    {
        $accessToken = $this->fetchAccessToken($config);
        $folderId = $this->extractFolderId($config);
        $folderName = $this->extractFolderName($config);

        if ($folderId === null && $folderName !== null) {
            $resolved = $this->findOrCreateFolder($accessToken, $folderName, createIfMissing: false);
            if ($resolved === null) {
                return [];
            }
            $folderId = $resolved['id'];
        }

        $queryParts = [
            "name contains 'heartbeat-backup-'",
            "name contains '.hbbak'",
            'trashed = false',
        ];
        if ($folderId !== null) {
            $queryParts[] = sprintf("'%s' in parents", $folderId);
        }

        $url = self::DRIVE_FILES_URL . '?' . http_build_query([
            'q' => implode(' and ', $queryParts),
            'orderBy' => 'modifiedTime desc',
            'pageSize' => '200',
            'fields' => 'files(id,name,size,modifiedTime)',
        ]);

        try {
            $response = $this->httpClient->request(
                method: 'GET',
                url: $url,
                headers: ['Authorization' => 'Bearer ' . $accessToken],
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Dateiliste fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Google Drive Dateiliste fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Google Drive Dateiliste');
        $rawFiles = is_array($data['files'] ?? null) ? $data['files'] : [];
        $files = [];

        foreach ($rawFiles as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $id = is_string($entry['id'] ?? null) ? $entry['id'] : '';
            $name = is_string($entry['name'] ?? null) ? $entry['name'] : '';
            if ($id === '' || !$this->isManagedBackupFilename($name)) {
                continue;
            }

            $size = is_numeric($entry['size'] ?? null) ? (int) $entry['size'] : 0;
            $modifiedAt = $this->parseDateTime(is_string($entry['modifiedTime'] ?? null) ? $entry['modifiedTime'] : null);

            $files[] = new CloudBackupFile(
                remoteId: $id,
                filename: $name,
                sizeBytes: $size,
                modifiedAtUtc: $modifiedAt,
            );
        }

        usort(
            $files,
            static fn (CloudBackupFile $a, CloudBackupFile $b): int => $b->modifiedAtUtc <=> $a->modifiedAtUtc,
        );

        return $files;
    }

    public function deleteBackup(array $config, string $remoteId): void
    {
        if (preg_match('/^[A-Za-z0-9_-]{3,128}$/', $remoteId) !== 1) {
            throw new CloudBackupException('Ungültige Google-Drive-Datei-ID zum Löschen.');
        }

        $accessToken = $this->fetchAccessToken($config);
        $url = self::DRIVE_FILES_URL . '/' . rawurlencode($remoteId);

        try {
            $response = $this->httpClient->request(
                method: 'DELETE',
                url: $url,
                headers: ['Authorization' => 'Bearer ' . $accessToken],
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Löschen fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 204 && $response->statusCode !== 200 && $response->statusCode !== 404) {
            throw new CloudBackupException(sprintf(
                'Google Drive Datei konnte nicht gelöscht werden (HTTP %d).',
                $response->statusCode,
            ));
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    private function fetchAccessToken(array $config): string
    {
        $clientId = $this->requireString($config, 'client_id', 'Google OAuth2 Client-ID');
        $clientSecret = $this->requireString($config, 'client_secret', 'Google OAuth2 Client-Secret');
        $refreshToken = $this->requireString($config, 'refresh_token', 'Google OAuth2 Refresh-Token');

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::OAUTH_TOKEN_URL,
                headers: ['Content-Type' => 'application/x-www-form-urlencoded; charset=UTF-8'],
                body: http_build_query([
                    'client_id' => $clientId,
                    'client_secret' => $clientSecret,
                    'refresh_token' => $refreshToken,
                    'grant_type' => 'refresh_token',
                ]),
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google OAuth2 Token-Abruf fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Google OAuth2 Token-Erneuerung fehlgeschlagen (HTTP %d). Bitte erneut mit Google verbinden.',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Google OAuth2 Token-Antwort');
        $token = is_string($data['access_token'] ?? null) ? trim($data['access_token']) : '';
        if ($token === '') {
            throw new CloudBackupException('Google OAuth2 lieferte keinen gültigen Access-Token zurück.');
        }

        return $token;
    }

    /**
     * @param array<string, mixed> $config
     */
    private function resolveFolderId(array $config, string $accessToken, bool $createIfMissing): ?string
    {
        $folderId = $this->extractFolderId($config);
        if ($folderId !== null) {
            return $folderId;
        }

        $folderName = $this->extractFolderName($config);
        if ($folderName === null) {
            return null;
        }

        $resolved = $this->findOrCreateFolder($accessToken, $folderName, $createIfMissing);

        return $resolved['id'] ?? null;
    }

    /**
     * Sucht idempotent nach einem von dieser App erstellten Ordner im Stammverzeichnis
     * und legt ihn bei Bedarf neu an (funktioniert mit Minimal-Scope `drive.file`).
     *
     * @return array{id: string, name: string}|null
     */
    private function findOrCreateFolder(string $accessToken, string $folderName, bool $createIfMissing): ?array
    {
        $escapedName = $this->escapeDriveQueryLiteral($folderName);
        $query = sprintf(
            "mimeType = '%s' and name = '%s' and trashed = false and 'root' in parents",
            self::DRIVE_FOLDER_MIME_TYPE,
            $escapedName,
        );

        $searchUrl = self::DRIVE_FILES_URL . '?' . http_build_query([
            'q' => $query,
            'pageSize' => '1',
            'orderBy' => 'createdTime asc',
            'fields' => 'files(id,name)',
        ]);

        try {
            $searchResponse = $this->httpClient->request(
                method: 'GET',
                url: $searchUrl,
                headers: ['Authorization' => 'Bearer ' . $accessToken],
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Ordnersuche fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($searchResponse->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Google Drive Ordnersuche fehlgeschlagen (HTTP %d).',
                $searchResponse->statusCode,
            ));
        }

        $searchData = $this->decodeJson($searchResponse->body, 'Google Drive Ordnersuche');
        $rawFiles = is_array($searchData['files'] ?? null) ? $searchData['files'] : [];
        foreach ($rawFiles as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $foundId = is_string($entry['id'] ?? null) ? trim($entry['id']) : '';
            if ($foundId !== '' && preg_match('/^[A-Za-z0-9_-]{3,128}$/', $foundId) === 1) {
                $foundName = is_string($entry['name'] ?? null) && trim($entry['name']) !== ''
                    ? trim($entry['name'])
                    : $folderName;

                return ['id' => $foundId, 'name' => $foundName];
            }
        }

        if (!$createIfMissing) {
            return null;
        }

        try {
            $createPayload = json_encode([
                'name' => $folderName,
                'mimeType' => self::DRIVE_FOLDER_MIME_TYPE,
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new CloudBackupException('Google Drive Ordner-Metadaten konnten nicht serialisiert werden.', 0, $e);
        }

        try {
            $createResponse = $this->httpClient->request(
                method: 'POST',
                url: self::DRIVE_FILES_URL . '?fields=id,name',
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                    'Content-Type' => 'application/json; charset=UTF-8',
                ],
                body: $createPayload,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Google Drive Ordner konnte nicht angelegt werden: ' . $e->getMessage(), 0, $e);
        }

        if ($createResponse->statusCode < 200 || $createResponse->statusCode >= 300) {
            throw new CloudBackupException(sprintf(
                'Google Drive Ordner konnte nicht angelegt werden (HTTP %d).',
                $createResponse->statusCode,
            ));
        }

        $createData = $this->decodeJson($createResponse->body, 'Google Drive Ordner-Erstellung');
        $createdId = is_string($createData['id'] ?? null) ? trim($createData['id']) : '';
        if ($createdId === '' || preg_match('/^[A-Za-z0-9_-]{3,128}$/', $createdId) !== 1) {
            throw new CloudBackupException('Google Drive Ordner-Erstellung lieferte keine gültige Ordner-ID zurück.');
        }

        $createdName = is_string($createData['name'] ?? null) && trim($createData['name']) !== ''
            ? trim($createData['name'])
            : $folderName;

        return ['id' => $createdId, 'name' => $createdName];
    }

    /**
     * @param array<string, mixed> $config
     */
    private function extractFolderId(array $config): ?string
    {
        $raw = is_string($config['folder_id'] ?? null) ? trim($config['folder_id']) : '';
        if ($raw === '') {
            return null;
        }
        if (preg_match('/^[A-Za-z0-9_-]{3,128}$/', $raw) !== 1) {
            throw new CloudBackupException('Ungültige Google-Drive-Ordner-ID (nur Buchstaben, Ziffern, - und _).');
        }

        return $raw;
    }

    /**
     * @param array<string, mixed> $config
     */
    private function extractFolderName(array $config): ?string
    {
        $raw = is_string($config['folder_name'] ?? null) ? trim($config['folder_name']) : '';
        if ($raw === '') {
            return null;
        }
        if (mb_strlen($raw, 'UTF-8') > 100 || preg_match('/[\x00-\x1F\x7F\/\\\\]/', $raw) === 1) {
            throw new CloudBackupException('Ungültiger Google-Drive-Ordnername (max. 100 Zeichen, keine Schrägstriche oder Steuerzeichen).');
        }

        return $raw;
    }

    private function escapeDriveQueryLiteral(string $value): string
    {
        return str_replace(['\\', "'"], ['\\\\', "\\'"], $value);
    }

    /**
     * @param array<string, mixed> $config
     */
    private function requireString(array $config, string $key, string $label): string
    {
        $val = is_string($config[$key] ?? null) ? trim($config[$key]) : '';
        if ($val === '') {
            throw new CloudBackupException(sprintf('%s fehlt in der Ziel-Konfiguration.', $label));
        }

        return $val;
    }

    private function sanitizeBackupFilename(string $filename): string
    {
        $base = basename($filename);
        if (!$this->isManagedBackupFilename($base)) {
            throw new CloudBackupException('Ungültiger Backup-Dateiname für Cloud-Upload.');
        }

        return $base;
    }

    private function isManagedBackupFilename(string $filename): bool
    {
        return preg_match('/^heartbeat-backup-[0-9A-Za-z_-]+\.hbbak$/', $filename) === 1;
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeJson(string $body, string $context): array
    {
        try {
            $decoded = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new CloudBackupException($context . ' enthält kein gültiges JSON.', 0, $e);
        }

        if (!is_array($decoded)) {
            throw new CloudBackupException($context . ' hat ein unerwartetes Format.');
        }

        return $decoded;
    }

    private function parseDateTime(?string $raw): DateTimeImmutable
    {
        if ($raw !== null && $raw !== '') {
            try {
                return (new DateTimeImmutable($raw))->setTimezone(new DateTimeZone('UTC'));
            } catch (\Throwable) {
                // Fallback auf aktuellen UTC-Zeitstempel
            }
        }

        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
