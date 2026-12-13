<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use App\Domain\Enum\CloudBackupProvider;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use DateTimeImmutable;
use DateTimeZone;
use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * WebDAV-Cloud-Backup-Adapter über HTTPS Basic Auth (Nextcloud, ownCloud, Hetzner Storage Box, HiDrive, E-017).
 *
 * Alle Anfragen laufen durch `SafeHttpClientInterface` (HTTPS-only, SSRF-Schutz, DNS-Pinning).
 * XML-Antworten (`PROPFIND`) werden strikt mit `LIBXML_NONET` geparst (XXE-Schutz, ASVS V1.2.8).
 */
final readonly class WebDavBackupAdapter implements CloudBackupStorageAdapterInterface
{
    private const int UPLOAD_TIMEOUT_SECONDS = 15;

    private const string PROPFIND_BODY = '<?xml version="1.0" encoding="UTF-8"?>'
        . '<d:propfind xmlns:d="DAV:">'
        . '<d:prop><d:getcontentlength/><d:getlastmodified/></d:prop>'
        . '</d:propfind>';

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getProvider(): CloudBackupProvider
    {
        return CloudBackupProvider::WebDav;
    }

    public function testConnection(array $config): string
    {
        $parsed = $this->parseConfig($config);

        try {
            $response = $this->httpClient->request(
                method: 'PROPFIND',
                url: $parsed['baseUrl'] . '/',
                headers: [
                    'Authorization' => $parsed['authHeader'],
                    'Depth' => '0',
                    'Content-Type' => 'application/xml; charset=UTF-8',
                ],
                body: self::PROPFIND_BODY,
                allowedHosts: null,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('WebDAV-Verbindung fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 207 && $response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'WebDAV-Verbindungstest fehlgeschlagen (HTTP %d). Prüfe URL, Benutzername und Passwort.',
                $response->statusCode,
            ));
        }

        return 'Verbindung zum WebDAV-Zielordner erfolgreich.';
    }

    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile
    {
        $safeFilename = $this->sanitizeBackupFilename($filename);
        $parsed = $this->parseConfig($config);
        $url = $parsed['baseUrl'] . '/' . rawurlencode($safeFilename);

        try {
            $response = $this->httpClient->request(
                method: 'PUT',
                url: $url,
                headers: [
                    'Authorization' => $parsed['authHeader'],
                    'Content-Type' => 'application/octet-stream',
                ],
                body: $binaryContent,
                allowedHosts: null,
                connectTimeoutSeconds: 5,
                timeoutSeconds: self::UPLOAD_TIMEOUT_SECONDS,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('WebDAV-Upload fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode < 200 || $response->statusCode >= 300) {
            throw new CloudBackupException(sprintf(
                'WebDAV-Upload abgelehnt (HTTP %d).',
                $response->statusCode,
            ));
        }

        return new CloudBackupFile(
            remoteId: $safeFilename,
            filename: $safeFilename,
            sizeBytes: strlen($binaryContent),
            modifiedAtUtc: new DateTimeImmutable('now', new DateTimeZone('UTC')),
        );
    }

    public function listBackups(array $config): array
    {
        $parsed = $this->parseConfig($config);

        try {
            $response = $this->httpClient->request(
                method: 'PROPFIND',
                url: $parsed['baseUrl'] . '/',
                headers: [
                    'Authorization' => $parsed['authHeader'],
                    'Depth' => '1',
                    'Content-Type' => 'application/xml; charset=UTF-8',
                ],
                body: self::PROPFIND_BODY,
                allowedHosts: null,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('WebDAV-Dateiliste fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 207 && $response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'WebDAV-Dateiliste fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        return $this->parsePropfindXml($response->body);
    }

    public function deleteBackup(array $config, string $remoteId): void
    {
        $safeFilename = $this->sanitizeBackupFilename($remoteId);
        $parsed = $this->parseConfig($config);
        $url = $parsed['baseUrl'] . '/' . rawurlencode($safeFilename);

        try {
            $response = $this->httpClient->request(
                method: 'DELETE',
                url: $url,
                headers: ['Authorization' => $parsed['authHeader']],
                allowedHosts: null,
                connectTimeoutSeconds: 4,
                timeoutSeconds: 10,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('WebDAV-Löschen fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }

        if ($response->statusCode !== 204 && $response->statusCode !== 200 && $response->statusCode !== 404) {
            throw new CloudBackupException(sprintf(
                'WebDAV-Datei konnte nicht gelöscht werden (HTTP %d).',
                $response->statusCode,
            ));
        }
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array{baseUrl: string, authHeader: string}
     */
    private function parseConfig(array $config): array
    {
        $urlRaw = is_string($config['url'] ?? null) ? trim($config['url']) : '';
        $username = is_string($config['username'] ?? null) ? trim($config['username']) : '';
        $password = is_string($config['password'] ?? null) ? $config['password'] : '';

        if ($urlRaw === '' || !str_starts_with(strtolower($urlRaw), 'https://')) {
            throw new CloudBackupException('WebDAV-URL muss mit https:// beginnen.');
        }
        if ($username === '' || $password === '') {
            throw new CloudBackupException('WebDAV-Benutzername und Passwort sind erforderlich.');
        }

        return [
            'baseUrl' => rtrim($urlRaw, '/'),
            'authHeader' => 'Basic ' . base64_encode($username . ':' . $password),
        ];
    }

    /**
     * @return list<CloudBackupFile>
     */
    private function parsePropfindXml(string $xmlBody): array
    {
        $dom = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        try {
            $loaded = $dom->loadXML($xmlBody, LIBXML_NONET | LIBXML_NOCDATA);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($prev);
        }

        if (!$loaded) {
            throw new CloudBackupException('WebDAV-PROPFIND-Antwort konnte nicht als XML geparst werden.');
        }

        $xpath = new DOMXPath($dom);
        $xpath->registerNamespace('d', 'DAV:');

        $responses = $xpath->query('//d:response');
        if ($responses === false) {
            return [];
        }

        $files = [];
        foreach ($responses as $node) {
            if (!$node instanceof DOMElement) {
                continue;
            }
            $href = trim((string) $xpath->evaluate('string(d:href)', $node));
            if ($href === '') {
                continue;
            }
            $decodedPath = rawurldecode(rtrim($href, '/'));
            $filename = basename($decodedPath);
            if (!$this->isManagedBackupFilename($filename)) {
                continue;
            }

            $sizeStr = trim((string) $xpath->evaluate('string(.//d:getcontentlength)', $node));
            $modStr = trim((string) $xpath->evaluate('string(.//d:getlastmodified)', $node));

            $files[] = new CloudBackupFile(
                remoteId: $filename,
                filename: $filename,
                sizeBytes: is_numeric($sizeStr) ? max(0, (int) $sizeStr) : 0,
                modifiedAtUtc: $this->parseDateTime($modStr),
            );
        }

        usort(
            $files,
            static fn (CloudBackupFile $a, CloudBackupFile $b): int => $b->modifiedAtUtc <=> $a->modifiedAtUtc,
        );

        return $files;
    }

    private function sanitizeBackupFilename(string $filename): string
    {
        $base = basename($filename);
        if (!$this->isManagedBackupFilename($base)) {
            throw new CloudBackupException('Ungültiger Backup-Dateiname für WebDAV.');
        }

        return $base;
    }

    private function isManagedBackupFilename(string $filename): bool
    {
        return preg_match('/^heartbeat-backup-[0-9A-Za-z_-]+\.hbbak$/', $filename) === 1;
    }

    private function parseDateTime(string $raw): DateTimeImmutable
    {
        if ($raw !== '') {
            try {
                return (new DateTimeImmutable($raw))->setTimezone(new DateTimeZone('UTC'));
            } catch (\Throwable) {
                // Fallback
            }
        }

        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
