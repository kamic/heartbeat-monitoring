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
 * Dropbox-Cloud-Backup-Adapter (OAuth2 Refresh Token, App-Folder oder Zielpfad, E-017).
 *
 * Nutzt ausschließlich die offizielle Dropbox-API v2 über `SafeHttpClientInterface`
 * mit strikter Host-Allowlist (`api.dropboxapi.com`, `content.dropboxapi.com`).
 */
final readonly class DropboxBackupAdapter implements CloudBackupStorageAdapterInterface
{
    public const string OAUTH_AUTH_URL = 'https://www.dropbox.com/oauth2/authorize';
    public const string OAUTH_TOKEN_URL = 'https://api.dropboxapi.com/oauth2/token';

    private const string API_LIST_FOLDER_URL = 'https://api.dropboxapi.com/2/files/list_folder';
    private const string API_DELETE_URL = 'https://api.dropboxapi.com/2/files/delete_v2';
    private const string API_ACCOUNT_URL = 'https://api.dropboxapi.com/2/users/get_current_account';
    private const string CONTENT_UPLOAD_URL = 'https://content.dropboxapi.com/2/files/upload';

    /** @var list<string> */
    private const array ALLOWED_HOSTS = ['api.dropboxapi.com', 'content.dropboxapi.com'];

    private const int UPLOAD_TIMEOUT_SECONDS = 15;

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getProvider(): CloudBackupProvider
    {
        return CloudBackupProvider::Dropbox;
    }

    public function testConnection(array $config): string
    {
        $accessToken = $this->fetchAccessToken($config);
        $this->normalizeFolderPath($config);

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::API_ACCOUNT_URL,
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                ],
                body: null,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Dropbox Verbindung fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Dropbox API-Test fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Dropbox Konto-Antwort');
        $nameObj = is_array($data['name'] ?? null) ? $data['name'] : [];
        $displayName = is_string($nameObj['display_name'] ?? null) ? $nameObj['display_name'] : 'Dropbox-Konto';

        return sprintf('Verbindung zu Dropbox erfolgreich (%s).', $displayName);
    }

    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile
    {
        $safeFilename = $this->sanitizeBackupFilename($filename);
        $accessToken = $this->fetchAccessToken($config);
        $folderPath = $this->normalizeFolderPath($config);
        $targetPath = $folderPath . '/' . $safeFilename;

        try {
            $apiArg = json_encode([
                'path' => $targetPath,
                'mode' => 'overwrite',
                'autorename' => false,
                'mute' => true,
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new CloudBackupException('Dropbox Upload-Header konnte nicht serialisiert werden.', 0, $e);
        }

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::CONTENT_UPLOAD_URL,
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                    'Content-Type' => 'application/octet-stream',
                    'Dropbox-API-Arg' => $apiArg,
                ],
                body: $binaryContent,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 5,
                timeoutSeconds: self::UPLOAD_TIMEOUT_SECONDS,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Dropbox Upload fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode < 200 || $response->statusCode >= 300) {
            throw new CloudBackupException(sprintf(
                'Dropbox Upload abgelehnt (HTTP %d).',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Dropbox Upload-Antwort');
        $pathLower = is_string($data['path_lower'] ?? null) ? $data['path_lower'] : $targetPath;
        $size = is_numeric($data['size'] ?? null) ? (int) $data['size'] : strlen($binaryContent);
        $modifiedAt = $this->parseDateTime(is_string($data['server_modified'] ?? null) ? $data['server_modified'] : null);

        return new CloudBackupFile(
            remoteId: $pathLower,
            filename: $safeFilename,
            sizeBytes: $size,
            modifiedAtUtc: $modifiedAt,
        );
    }

    public function listBackups(array $config): array
    {
        $accessToken = $this->fetchAccessToken($config);
        $folderPath = $this->normalizeFolderPath($config);

        try {
            $payload = json_encode([
                'path' => $folderPath,
                'recursive' => false,
                'limit' => 200,
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new CloudBackupException('Dropbox List-Request konnte nicht serialisiert werden.', 0, $e);
        }

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::API_LIST_FOLDER_URL,
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                    'Content-Type' => 'application/json; charset=UTF-8',
                ],
                body: $payload,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Dropbox Dateiliste fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        // Ordner existiert noch nicht (409 path/not_found) -> leere Liste
        if ($response->statusCode === 409) {
            return [];
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Dropbox Dateiliste fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Dropbox Dateiliste');
        $entries = is_array($data['entries'] ?? null) ? $data['entries'] : [];
        $files = [];

        foreach ($entries as $entry) {
            if (!is_array($entry) || ($entry['.tag'] ?? null) !== 'file') {
                continue;
            }
            $name = is_string($entry['name'] ?? null) ? $entry['name'] : '';
            $path = is_string($entry['path_lower'] ?? null) ? $entry['path_lower'] : '';
            if ($path === '' || !$this->isManagedBackupFilename($name)) {
                continue;
            }

            $files[] = new CloudBackupFile(
                remoteId: $path,
                filename: $name,
                sizeBytes: is_numeric($entry['size'] ?? null) ? (int) $entry['size'] : 0,
                modifiedAtUtc: $this->parseDateTime(is_string($entry['server_modified'] ?? null) ? $entry['server_modified'] : null),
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
        if (!str_starts_with($remoteId, '/') || str_contains($remoteId, '..') || !$this->isManagedBackupFilename(basename($remoteId))) {
            throw new CloudBackupException('Ungültiger Dropbox-Dateipfad zum Löschen.');
        }

        $folderPath = $this->normalizeFolderPath($config);
        $expectedDir = $folderPath === '' ? '/' : $folderPath;
        $actualDir = str_replace('\\', '/', dirname($remoteId));
        if (strtolower($actualDir) !== strtolower($expectedDir)) {
            throw new CloudBackupException('Dropbox-Dateipfad liegt außerhalb des konfigurierten Zielordners.');
        }

        $accessToken = $this->fetchAccessToken($config);
        try {
            $payload = json_encode(['path' => $remoteId], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new CloudBackupException('Dropbox Delete-Request konnte nicht serialisiert werden.', 0, $e);
        }

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::API_DELETE_URL,
                headers: [
                    'Authorization' => 'Bearer ' . $accessToken,
                    'Content-Type' => 'application/json; charset=UTF-8',
                ],
                body: $payload,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Dropbox Löschen fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200 && $response->statusCode !== 409) {
            throw new CloudBackupException(sprintf(
                'Dropbox Datei konnte nicht gelöscht werden (HTTP %d).',
                $response->statusCode,
            ));
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    private function fetchAccessToken(array $config): string
    {
        $clientId = $this->requireString($config, 'client_id', 'Dropbox App-Key (Client-ID)');
        $clientSecret = $this->requireString($config, 'client_secret', 'Dropbox App-Secret');
        $refreshToken = $this->requireString($config, 'refresh_token', 'Dropbox Refresh-Token');

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: self::OAUTH_TOKEN_URL,
                headers: ['Content-Type' => 'application/x-www-form-urlencoded; charset=UTF-8'],
                body: http_build_query([
                    'grant_type' => 'refresh_token',
                    'refresh_token' => $refreshToken,
                    'client_id' => $clientId,
                    'client_secret' => $clientSecret,
                ]),
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('Dropbox OAuth2 Token-Abruf fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'Dropbox OAuth2 Token-Erneuerung fehlgeschlagen (HTTP %d). Bitte erneut mit Dropbox verbinden.',
                $response->statusCode,
            ));
        }

        $data = $this->decodeJson($response->body, 'Dropbox OAuth2 Token-Antwort');
        $token = is_string($data['access_token'] ?? null) ? trim($data['access_token']) : '';
        if ($token === '') {
            throw new CloudBackupException('Dropbox OAuth2 lieferte keinen gültigen Access-Token zurück.');
        }

        return $token;
    }

    /**
     * @param array<string, mixed> $config
     */
    private function normalizeFolderPath(array $config): string
    {
        $raw = is_string($config['folder_path'] ?? null) ? trim($config['folder_path']) : '';
        if ($raw === '' || $raw === '/') {
            return '';
        }
        if (str_contains($raw, '..') || preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
            throw new CloudBackupException('Ungültiger Dropbox-Zielpfad.');
        }

        return '/' . trim($raw, '/');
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
            throw new CloudBackupException('Ungültiger Backup-Dateiname für Dropbox-Upload.');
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
                // Fallback
            }
        }

        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
