<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use App\Domain\Enum\CloudBackupProvider;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use DateTimeImmutable;
use DateTimeZone;
use SimpleXMLElement;

/**
 * S3-kompatibler Cloud-Backup-Adapter mit AWS Signature Version 4 (E-017).
 *
 * Kompatibel mit AWS S3, Cloudflare R2, Backblaze B2, Hetzner Object Storage und MinIO
 * (Path-Style über expliziten HTTPS-Endpoint). Alle Anfragen laufen durch
 * `SafeHttpClientInterface` (HTTPS-only, SSRF-Schutz, DNS-Pinning, keine Redirects).
 */
final readonly class S3CompatibleBackupAdapter implements CloudBackupStorageAdapterInterface
{
    private const int UPLOAD_TIMEOUT_SECONDS = 15;

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getProvider(): CloudBackupProvider
    {
        return CloudBackupProvider::S3;
    }

    public function testConnection(array $config): string
    {
        $parsed = $this->parseConfig($config);
        $query = [
            'list-type' => '2',
            'max-keys' => '1',
        ];
        if ($parsed['prefix'] !== '') {
            $query['prefix'] = $parsed['prefix'];
        }

        $response = $this->signedRequest(
            config: $parsed,
            method: 'GET',
            objectKey: null,
            queryParams: $query,
            body: '',
            contentType: null,
            timeoutSeconds: 10,
        );

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'S3-Verbindungstest fehlgeschlagen (HTTP %d). Prüfe Endpoint, Region, Bucket und Zugangsdaten.',
                $response->statusCode,
            ));
        }

        return sprintf('Verbindung zu S3-Bucket "%s" erfolgreich.', $parsed['bucket']);
    }

    public function uploadBackup(array $config, string $filename, string $binaryContent): CloudBackupFile
    {
        $safeFilename = $this->sanitizeBackupFilename($filename);
        $parsed = $this->parseConfig($config);
        $objectKey = $parsed['prefix'] . $safeFilename;

        $response = $this->signedRequest(
            config: $parsed,
            method: 'PUT',
            objectKey: $objectKey,
            queryParams: [],
            body: $binaryContent,
            contentType: 'application/octet-stream',
            timeoutSeconds: self::UPLOAD_TIMEOUT_SECONDS,
        );

        if ($response->statusCode < 200 || $response->statusCode >= 300) {
            throw new CloudBackupException(sprintf(
                'S3-Upload abgelehnt (HTTP %d).',
                $response->statusCode,
            ));
        }

        return new CloudBackupFile(
            remoteId: $objectKey,
            filename: $safeFilename,
            sizeBytes: strlen($binaryContent),
            modifiedAtUtc: new DateTimeImmutable('now', new DateTimeZone('UTC')),
        );
    }

    public function listBackups(array $config): array
    {
        $parsed = $this->parseConfig($config);
        $query = [
            'list-type' => '2',
            'max-keys' => '200',
            'prefix' => $parsed['prefix'] . 'heartbeat-backup-',
        ];

        $response = $this->signedRequest(
            config: $parsed,
            method: 'GET',
            objectKey: null,
            queryParams: $query,
            body: '',
            contentType: null,
            timeoutSeconds: 10,
        );

        if ($response->statusCode !== 200) {
            throw new CloudBackupException(sprintf(
                'S3-Dateiliste fehlgeschlagen (HTTP %d).',
                $response->statusCode,
            ));
        }

        return $this->parseListObjectsV2Xml($response->body, $parsed['prefix']);
    }

    public function deleteBackup(array $config, string $remoteId): void
    {
        $parsed = $this->parseConfig($config);
        $normalizedKey = ltrim($remoteId, '/');
        if ($normalizedKey === '' || str_contains($normalizedKey, '..')) {
            throw new CloudBackupException('Ungültiger S3-Objektschlüssel zum Löschen.');
        }
        if ($parsed['prefix'] !== '' && !str_starts_with($normalizedKey, $parsed['prefix'])) {
            throw new CloudBackupException('S3-Objektschlüssel liegt außerhalb des konfigurierten Präfixes.');
        }

        $response = $this->signedRequest(
            config: $parsed,
            method: 'DELETE',
            objectKey: $normalizedKey,
            queryParams: [],
            body: '',
            contentType: null,
            timeoutSeconds: 10,
        );

        if ($response->statusCode !== 204 && $response->statusCode !== 200 && $response->statusCode !== 404) {
            throw new CloudBackupException(sprintf(
                'S3-Objekt konnte nicht gelöscht werden (HTTP %d).',
                $response->statusCode,
            ));
        }
    }

    /**
     * Erzeugt die vollständigen AWS-Signature-Version-4-Header (auch direkt unit-testbar).
     *
     * @param array<string, string> $queryParams
     *
     * @return array<string, string>
     */
    public function buildSigV4Headers(
        string $method,
        string $host,
        string $canonicalUri,
        array $queryParams,
        string $payload,
        string $accessKeyId,
        string $secretAccessKey,
        string $region,
        ?string $contentType = null,
        ?DateTimeImmutable $now = null,
    ): array {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $amzDate = $utcNow->format('Ymd\THis\Z');
        $dateStamp = $utcNow->format('Ymd');
        $payloadHash = hash('sha256', $payload);

        ksort($queryParams);
        $encodedQueryParts = [];
        foreach ($queryParams as $k => $v) {
            $encodedQueryParts[] = rawurlencode($k) . '=' . rawurlencode($v);
        }
        $canonicalQueryString = implode('&', $encodedQueryParts);

        $headersToSign = [
            'host' => strtolower($host),
            'x-amz-content-sha256' => $payloadHash,
            'x-amz-date' => $amzDate,
        ];
        if ($contentType !== null && $contentType !== '') {
            $headersToSign['content-type'] = $contentType;
        }
        ksort($headersToSign);

        $canonicalHeaders = '';
        foreach ($headersToSign as $headerName => $headerVal) {
            $canonicalHeaders .= $headerName . ':' . trim($headerVal) . "\n";
        }
        $signedHeaders = implode(';', array_keys($headersToSign));

        $canonicalRequest = implode("\n", [
            strtoupper($method),
            $canonicalUri,
            $canonicalQueryString,
            $canonicalHeaders,
            $signedHeaders,
            $payloadHash,
        ]);

        $credentialScope = sprintf('%s/%s/s3/aws4_request', $dateStamp, $region);
        $stringToSign = implode("\n", [
            'AWS4-HMAC-SHA256',
            $amzDate,
            $credentialScope,
            hash('sha256', $canonicalRequest),
        ]);

        $kDate = hash_hmac('sha256', $dateStamp, 'AWS4' . $secretAccessKey, true);
        $kRegion = hash_hmac('sha256', $region, $kDate, true);
        $kService = hash_hmac('sha256', 's3', $kRegion, true);
        $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
        $signature = hash_hmac('sha256', $stringToSign, $kSigning);

        $authorization = sprintf(
            'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s',
            $accessKeyId,
            $credentialScope,
            $signedHeaders,
            $signature,
        );

        $outHeaders = [
            'Authorization' => $authorization,
            'x-amz-date' => $amzDate,
            'x-amz-content-sha256' => $payloadHash,
        ];
        if ($contentType !== null && $contentType !== '') {
            $outHeaders['Content-Type'] = $contentType;
        }

        return $outHeaders;
    }

    /**
     * @param array{endpoint: string, host: string, basePath: string, region: string, bucket: string, prefix: string, accessKeyId: string, secretAccessKey: string} $config
     * @param array<string, string> $queryParams
     */
    private function signedRequest(
        array $config,
        string $method,
        ?string $objectKey,
        array $queryParams,
        string $body,
        ?string $contentType,
        int $timeoutSeconds,
    ): \App\Infrastructure\Http\HttpResponse {
        $pathSegments = [];
        if ($config['basePath'] !== '') {
            foreach (explode('/', trim($config['basePath'], '/')) as $seg) {
                if ($seg !== '') {
                    $pathSegments[] = rawurlencode($seg);
                }
            }
        }
        $pathSegments[] = rawurlencode($config['bucket']);
        if ($objectKey !== null && $objectKey !== '') {
            foreach (explode('/', ltrim($objectKey, '/')) as $seg) {
                $pathSegments[] = rawurlencode($seg);
            }
        }

        $canonicalUri = '/' . implode('/', $pathSegments);
        $headers = $this->buildSigV4Headers(
            method: $method,
            host: $config['host'],
            canonicalUri: $canonicalUri,
            queryParams: $queryParams,
            payload: $body,
            accessKeyId: $config['accessKeyId'],
            secretAccessKey: $config['secretAccessKey'],
            region: $config['region'],
            contentType: $contentType,
        );

        ksort($queryParams);
        $queryString = '';
        if ($queryParams !== []) {
            $parts = [];
            foreach ($queryParams as $k => $v) {
                $parts[] = rawurlencode($k) . '=' . rawurlencode($v);
            }
            $queryString = '?' . implode('&', $parts);
        }

        $url = $config['endpoint'] . $canonicalUri . $queryString;

        try {
            return $this->httpClient->request(
                method: $method,
                url: $url,
                headers: $headers,
                body: $body !== '' ? $body : null,
                allowedHosts: null,
                connectTimeoutSeconds: 4,
                timeoutSeconds: $timeoutSeconds,
            );
        } catch (SafeHttpException $e) {
            throw new CloudBackupException('S3-Anfrage fehlgeschlagen: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array{endpoint: string, host: string, basePath: string, region: string, bucket: string, prefix: string, accessKeyId: string, secretAccessKey: string}
     */
    private function parseConfig(array $config): array
    {
        $endpointRaw = is_string($config['endpoint'] ?? null) ? trim($config['endpoint']) : '';
        $region = is_string($config['region'] ?? null) ? strtolower(trim($config['region'])) : '';
        $bucket = is_string($config['bucket'] ?? null) ? trim($config['bucket']) : '';
        $prefixRaw = is_string($config['prefix'] ?? null) ? trim($config['prefix']) : '';
        $accessKeyId = is_string($config['access_key_id'] ?? null) ? trim($config['access_key_id']) : '';
        $secretAccessKey = is_string($config['secret_access_key'] ?? null) ? trim($config['secret_access_key']) : '';

        if ($endpointRaw === '' || !str_starts_with(strtolower($endpointRaw), 'https://')) {
            throw new CloudBackupException('S3-Endpoint muss mit https:// beginnen.');
        }
        $parts = parse_url(rtrim($endpointRaw, '/'));
        if (!is_array($parts) || !isset($parts['host']) || $parts['host'] === '') {
            throw new CloudBackupException('Ungültiger S3-Endpoint.');
        }

        if ($region === '' || preg_match('/^[a-z0-9-]{2,32}$/', $region) !== 1) {
            throw new CloudBackupException('Ungültige S3-Region (z. B. eu-central-1 oder auto).');
        }
        if ($bucket === '' || preg_match('/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $bucket) !== 1) {
            throw new CloudBackupException('Ungültiger S3-Bucket-Name.');
        }
        if ($accessKeyId === '' || $secretAccessKey === '') {
            throw new CloudBackupException('S3 Access Key ID und Secret Access Key sind erforderlich.');
        }

        $prefix = trim($prefixRaw, '/');
        if ($prefix !== '') {
            if (str_contains($prefix, '..') || preg_match('/[\x00-\x1F\x7F]/', $prefix) === 1) {
                throw new CloudBackupException('Ungültiger S3-Präfix.');
            }
            $prefix .= '/';
        }

        $port = isset($parts['port']) && $parts['port'] !== 443 ? ':' . (string) $parts['port'] : '';
        $schemeHost = 'https://' . strtolower($parts['host']) . $port;
        $basePath = isset($parts['path']) ? trim($parts['path'], '/') : '';

        return [
            'endpoint' => $schemeHost,
            'host' => strtolower($parts['host']) . $port,
            'basePath' => $basePath,
            'region' => $region,
            'bucket' => $bucket,
            'prefix' => $prefix,
            'accessKeyId' => $accessKeyId,
            'secretAccessKey' => $secretAccessKey,
        ];
    }

    /**
     * @return list<CloudBackupFile>
     */
    private function parseListObjectsV2Xml(string $xmlBody, string $prefix): array
    {
        $prevUseInternalErrors = libxml_use_internal_errors(true);
        try {
            $xml = simplexml_load_string($xmlBody, SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($prevUseInternalErrors);
        }

        if (!$xml instanceof SimpleXMLElement) {
            throw new CloudBackupException('S3-Dateiliste konnte nicht als XML geparst werden.');
        }

        $files = [];
        foreach ($xml->Contents as $item) {
            $key = trim((string) $item->Key);
            $filename = $prefix !== '' && str_starts_with($key, $prefix)
                ? substr($key, strlen($prefix))
                : basename($key);
            if (str_contains($filename, '/') || !$this->isManagedBackupFilename($filename)) {
                continue;
            }

            $size = (int) ((string) $item->Size);
            $lastModifiedRaw = trim((string) $item->LastModified);
            $modifiedAt = $this->parseDateTime($lastModifiedRaw);

            $files[] = new CloudBackupFile(
                remoteId: $key,
                filename: $filename,
                sizeBytes: max(0, $size),
                modifiedAtUtc: $modifiedAt,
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
            throw new CloudBackupException('Ungültiger Backup-Dateiname für S3-Upload.');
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
