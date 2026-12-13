<?php

declare(strict_types=1);

namespace App\Tests\Unit\Infrastructure\CloudBackup;

use App\Infrastructure\CloudBackup\CloudBackupException;
use App\Infrastructure\CloudBackup\DropboxBackupAdapter;
use App\Infrastructure\CloudBackup\GoogleDriveBackupAdapter;
use App\Infrastructure\CloudBackup\S3CompatibleBackupAdapter;
use App\Infrastructure\CloudBackup\WebDavBackupAdapter;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\ValidatedTarget;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase;

final class CloudBackupAdaptersTest extends TestCase
{
    public function testGoogleDriveUploadListAndDelete(): void
    {
        $http = $this->createFakeHttpClient([
            new HttpResponse(200, '{"access_token":"gd_tok_1"}'),
            new HttpResponse(200, '{"id":"file_123","name":"heartbeat-backup-20261213-120000Z.hbbak","size":"12","modifiedTime":"2026-12-13T12:00:00Z"}'),
            new HttpResponse(200, '{"access_token":"gd_tok_2"}'),
            new HttpResponse(200, '{"files":[{"id":"file_002","name":"heartbeat-backup-20261213-120000Z.hbbak","size":"12","modifiedTime":"2026-12-13T12:00:00Z"},{"id":"file_000","name":"other.txt","size":"5","modifiedTime":"2026-12-13T11:00:00Z"},{"id":"file_001","name":"heartbeat-backup-20261212-120000Z.hbbak","size":"10","modifiedTime":"2026-12-12T12:00:00Z"}]}'),
            new HttpResponse(200, '{"access_token":"gd_tok_3"}'),
            new HttpResponse(204, ''),
        ]);

        $adapter = new GoogleDriveBackupAdapter($http);
        $config = [
            'client_id' => 'cid',
            'client_secret' => 'csec',
            'refresh_token' => 'rtok',
            'folder_id' => 'folder_ABC-123',
        ];

        $uploaded = $adapter->uploadBackup($config, 'heartbeat-backup-20261213-120000Z.hbbak', 'BINARY_DATA!');
        self::assertSame('file_123', $uploaded->remoteId);
        self::assertSame(12, $uploaded->sizeBytes);

        $files = $adapter->listBackups($config);
        self::assertCount(2, $files);
        self::assertSame('file_002', $files[0]->remoteId);
        self::assertSame('file_001', $files[1]->remoteId);

        $adapter->deleteBackup($config, 'file_001');
        self::assertSame('DELETE', $http->recordedRequests[5]['method']);
        self::assertStringContainsString('/files/file_001', $http->recordedRequests[5]['url']);
    }

    public function testGoogleDriveAutoCreatesFolderByNameAndEscapesQuery(): void
    {
        $http = $this->createFakeHttpClient([
            // testConnection: Token -> Ordnersuche (leer) -> Ordner anlegen
            new HttpResponse(200, '{"access_token":"gd_tok_1"}'),
            new HttpResponse(200, '{"files":[]}'),
            new HttpResponse(200, '{"id":"folder_auto_1","name":"Bob\'s Backups"}'),
            // uploadBackup: Token -> Ordnersuche (gefunden, idempotent) -> Upload
            new HttpResponse(200, '{"access_token":"gd_tok_2"}'),
            new HttpResponse(200, '{"files":[{"id":"folder_auto_1","name":"Bob\'s Backups"}]}'),
            new HttpResponse(200, '{"id":"file_999","name":"heartbeat-backup-20261213-120000Z.hbbak","size":"8","modifiedTime":"2026-12-13T12:00:00Z"}'),
            // listBackups bei nicht existierendem Ordner: Token -> Ordnersuche (leer) -> kein POST
            new HttpResponse(200, '{"access_token":"gd_tok_3"}'),
            new HttpResponse(200, '{"files":[]}'),
        ]);

        $adapter = new GoogleDriveBackupAdapter($http);
        $config = [
            'client_id' => 'cid',
            'client_secret' => 'csec',
            'refresh_token' => 'rtok',
            'folder_name' => "Bob's Backups",
        ];

        $message = $adapter->testConnection($config);
        self::assertStringContainsString("Bob's Backups", $message);
        self::assertStringContainsString('folder_auto_1', $message);

        // Query-Escaping (ASVS V1.2.1): Single-Quote muss escaped sein
        self::assertSame('GET', $http->recordedRequests[1]['method']);
        $parsedQuery = [];
        parse_str((string) parse_url($http->recordedRequests[1]['url'], PHP_URL_QUERY), $parsedQuery);
        self::assertIsString($parsedQuery['q'] ?? null);
        self::assertStringContainsString("name = 'Bob\\'s Backups'", $parsedQuery['q']);
        self::assertStringContainsString("mimeType = 'application/vnd.google-apps.folder'", $parsedQuery['q']);

        // Ordner-Erstellung via POST
        self::assertSame('POST', $http->recordedRequests[2]['method']);
        self::assertStringContainsString('/drive/v3/files?fields=id,name', $http->recordedRequests[2]['url']);
        self::assertStringContainsString('application/vnd.google-apps.folder', (string) $http->recordedRequests[2]['body']);

        // Upload nutzt gefundenen Ordner ohne erneutes POST
        $uploaded = $adapter->uploadBackup($config, 'heartbeat-backup-20261213-120000Z.hbbak', 'DATA1234');
        self::assertSame('file_999', $uploaded->remoteId);
        self::assertSame('POST', $http->recordedRequests[5]['method']);
        self::assertStringContainsString('"parents":["folder_auto_1"]', (string) $http->recordedRequests[5]['body']);

        // listBackups legt keinen Ordner an, wenn noch nicht vorhanden
        $listed = $adapter->listBackups($config);
        self::assertSame([], $listed);
        self::assertCount(8, $http->recordedRequests);
    }

    public function testGoogleDriveNotFoundFolderHintMentionsDriveFileScope(): void
    {
        $http = $this->createFakeHttpClient([
            new HttpResponse(200, '{"access_token":"gd_tok_1"}'),
            new HttpResponse(404, '{"error":{"code":404,"message":"File not found"}}'),
        ]);

        $adapter = new GoogleDriveBackupAdapter($http);

        $this->expectException(CloudBackupException::class);
        $this->expectExceptionMessage('drive.file');
        $adapter->testConnection([
            'client_id' => 'cid',
            'client_secret' => 'csec',
            'refresh_token' => 'rtok',
            'folder_id' => 'manual_folder_999',
        ]);
    }

    public function testGoogleDriveRejectsInvalidFolderName(): void
    {
        $http = $this->createFakeHttpClient([
            new HttpResponse(200, '{"access_token":"gd_tok_1"}'),
        ]);

        $adapter = new GoogleDriveBackupAdapter($http);

        $this->expectException(CloudBackupException::class);
        $this->expectExceptionMessage('Ungültiger Google-Drive-Ordnername');
        $adapter->testConnection([
            'client_id' => 'cid',
            'client_secret' => 'csec',
            'refresh_token' => 'rtok',
            'folder_name' => 'bad/folder',
        ]);
    }

    public function testS3SigV4SignatureAndListObjectsXml(): void
    {
        $xml = <<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Contents>
        <Key>backups/heartbeat-backup-20261212-030000Z.hbbak</Key>
        <LastModified>2026-12-12T03:00:00.000Z</LastModified>
        <Size>1024</Size>
    </Contents>
    <Contents>
        <Key>backups/heartbeat-backup-20261213-030000Z.hbbak</Key>
        <LastModified>2026-12-13T03:00:00.000Z</LastModified>
        <Size>2048</Size>
    </Contents>
    <Contents>
        <Key>backups/notes.txt</Key>
        <LastModified>2026-12-13T04:00:00.000Z</LastModified>
        <Size>10</Size>
    </Contents>
</ListBucketResult>
XML;

        $http = $this->createFakeHttpClient([
            new HttpResponse(200, ''),
            new HttpResponse(200, $xml),
            new HttpResponse(204, ''),
        ]);

        $adapter = new S3CompatibleBackupAdapter($http);
        $headers = $adapter->buildSigV4Headers(
            method: 'PUT',
            host: 's3.eu-central-1.amazonaws.com',
            canonicalUri: '/my-bucket/backups/heartbeat-backup-20261213-030000Z.hbbak',
            queryParams: [],
            payload: 'hello',
            accessKeyId: 'AKIAEXAMPLE',
            secretAccessKey: 'SECRETEXAMPLE',
            region: 'eu-central-1',
            contentType: 'application/octet-stream',
            now: new DateTimeImmutable('2026-12-13T03:00:00Z', new DateTimeZone('UTC')),
        );
        self::assertStringStartsWith('AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261213/eu-central-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=', $headers['Authorization']);
        self::assertSame(hash('sha256', 'hello'), $headers['x-amz-content-sha256']);

        $config = [
            'endpoint' => 'https://s3.eu-central-1.amazonaws.com',
            'region' => 'eu-central-1',
            'bucket' => 'my-bucket',
            'prefix' => 'backups',
            'access_key_id' => 'AKIAEXAMPLE',
            'secret_access_key' => 'SECRETEXAMPLE',
        ];

        $uploaded = $adapter->uploadBackup($config, 'heartbeat-backup-20261213-030000Z.hbbak', 'hello');
        self::assertSame('backups/heartbeat-backup-20261213-030000Z.hbbak', $uploaded->remoteId);

        $files = $adapter->listBackups($config);
        self::assertCount(2, $files);
        self::assertSame('heartbeat-backup-20261213-030000Z.hbbak', $files[0]->filename);
        self::assertSame('heartbeat-backup-20261212-030000Z.hbbak', $files[1]->filename);

        $adapter->deleteBackup($config, 'backups/heartbeat-backup-20261212-030000Z.hbbak');
        self::assertSame('DELETE', $http->recordedRequests[2]['method']);
    }

    public function testS3RejectsInsecureHttpEndpoint(): void
    {
        $http = $this->createFakeHttpClient([]);
        $adapter = new S3CompatibleBackupAdapter($http);

        $this->expectException(CloudBackupException::class);
        $adapter->testConnection([
            'endpoint' => 'http://s3.example.com',
            'region' => 'eu-central-1',
            'bucket' => 'my-bucket',
            'access_key_id' => 'a',
            'secret_access_key' => 'b',
        ]);
    }

    public function testWebDavTestUploadListAndDelete(): void
    {
        $propfindXml = <<<'XML'
<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
    <d:response>
        <d:href>/dav/backups/</d:href>
        <d:propstat><d:prop></d:prop></d:propstat>
    </d:response>
    <d:response>
        <d:href>/dav/backups/heartbeat-backup-20261213-030000Z.hbbak</d:href>
        <d:propstat>
            <d:prop>
                <d:getcontentlength>512</d:getcontentlength>
                <d:getlastmodified>Sun, 13 Dec 2026 03:00:00 GMT</d:getlastmodified>
            </d:prop>
        </d:propstat>
    </d:response>
</d:multistatus>
XML;

        $http = $this->createFakeHttpClient([
            new HttpResponse(207, $propfindXml),
            new HttpResponse(201, ''),
            new HttpResponse(207, $propfindXml),
            new HttpResponse(204, ''),
        ]);

        $adapter = new WebDavBackupAdapter($http);
        $config = [
            'url' => 'https://cloud.example.com/dav/backups',
            'username' => 'backupuser',
            'password' => 'secretpass',
        ];

        $msg = $adapter->testConnection($config);
        self::assertStringContainsString('WebDAV', $msg);

        $uploaded = $adapter->uploadBackup($config, 'heartbeat-backup-20261213-030000Z.hbbak', 'DATA');
        self::assertSame('heartbeat-backup-20261213-030000Z.hbbak', $uploaded->remoteId);

        $files = $adapter->listBackups($config);
        self::assertCount(1, $files);
        self::assertSame(512, $files[0]->sizeBytes);

        $adapter->deleteBackup($config, 'heartbeat-backup-20261213-030000Z.hbbak');
        self::assertSame('DELETE', $http->recordedRequests[3]['method']);
    }

    public function testDropboxUploadListAndDelete(): void
    {
        $http = $this->createFakeHttpClient([
            new HttpResponse(200, '{"access_token":"dbx_tok_1"}'),
            new HttpResponse(200, '{"path_lower":"/backups/heartbeat-backup-20261213-030000Z.hbbak","size":9,"server_modified":"2026-12-13T03:00:00Z"}'),
            new HttpResponse(200, '{"access_token":"dbx_tok_2"}'),
            new HttpResponse(200, '{"entries":[{".tag":"file","name":"heartbeat-backup-20261213-030000Z.hbbak","path_lower":"/backups/heartbeat-backup-20261213-030000Z.hbbak","size":9,"server_modified":"2026-12-13T03:00:00Z"}]}'),
            new HttpResponse(200, '{"access_token":"dbx_tok_3"}'),
            new HttpResponse(200, '{"metadata":{}}'),
        ]);

        $adapter = new DropboxBackupAdapter($http);
        $config = [
            'client_id' => 'dbx_cid',
            'client_secret' => 'dbx_sec',
            'refresh_token' => 'dbx_rt',
            'folder_path' => '/backups',
        ];

        $uploaded = $adapter->uploadBackup($config, 'heartbeat-backup-20261213-030000Z.hbbak', '123456789');
        self::assertSame('/backups/heartbeat-backup-20261213-030000Z.hbbak', $uploaded->remoteId);

        $files = $adapter->listBackups($config);
        self::assertCount(1, $files);

        $adapter->deleteBackup($config, '/backups/heartbeat-backup-20261213-030000Z.hbbak');
        self::assertStringContainsString('/2/files/delete_v2', $http->recordedRequests[5]['url']);
    }

    /**
     * @param list<HttpResponse> $responses
     */
    private function createFakeHttpClient(array $responses): FakeSafeHttpClient
    {
        return new FakeSafeHttpClient($responses);
    }
}

final class FakeSafeHttpClient implements SafeHttpClientInterface
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: ?string}> */
    public array $recordedRequests = [];

    private int $cursor = 0;

    /**
     * @param list<HttpResponse> $responses
     */
    public function __construct(
        private array $responses,
    ) {
    }

    public function validateUrl(string $url, ?array $allowedHosts = null): ValidatedTarget
    {
        return new ValidatedTarget($url, 'example.com', 443, '93.184.216.34', ['93.184.216.34']);
    }

    public function request(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
        ?array $allowedHosts = null,
        int $connectTimeoutSeconds = 3,
        int $timeoutSeconds = 5,
    ): HttpResponse {
        $this->recordedRequests[] = [
            'method' => $method,
            'url' => $url,
            'headers' => $headers,
            'body' => $body,
        ];

        return $this->responses[$this->cursor++] ?? new HttpResponse(500, 'no stub response');
    }

    public function get(string $url, array $headers = [], ?array $allowedHosts = null): HttpResponse
    {
        return $this->request('GET', $url, $headers, null, $allowedHosts);
    }

    public function postJson(string $url, array $payload, array $headers = [], ?array $allowedHosts = null): HttpResponse
    {
        return $this->request('POST', $url, $headers, (string) json_encode($payload), $allowedHosts);
    }

    public function postForm(string $url, array $fields, array $headers = [], ?array $allowedHosts = null): HttpResponse
    {
        return $this->request('POST', $url, $headers, http_build_query($fields), $allowedHosts);
    }
}
