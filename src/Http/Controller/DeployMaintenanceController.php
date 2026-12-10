<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Service\System\DeployDatabaseService;
use JsonException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Zustandsloser HTTP-Controller für SFTP-autorisierte DB-Wartung (`POST /cron/deploy-db`, `E-006`).
 *
 * Läuft ausschließlich auf der Ping-/Cron-Subdomain (HTTPS-only / 426 bei Klartext, auf UI-Subdomain
 * per `HostIsolationMiddleware` & `.htaccess` mit 404 gesperrt, ohne Session/CSRF/`.htpasswd`-Konflikt).
 * Ohne aktive SFTP-Task-Datei (`var/.deploy-task.json`) liefert der Endpunkt stets HTTP 404.
 */
final readonly class DeployMaintenanceController
{
    public function __construct(
        private DeployDatabaseService $deployDatabaseService,
    ) {
    }

    public function handle(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $authHeader = $request->getHeaderLine('Authorization');
        $serverParams = $request->getServerParams();
        $remoteAddr = $serverParams['REMOTE_ADDR'] ?? null;
        $ipAddress = is_string($remoteAddr) ? trim($remoteAddr) : '';

        $result = $this->deployDatabaseService->executeAuthorizedTask($authHeader, $ipAddress);

        try {
            $json = json_encode($result->payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            $json = '{"ok":false,"error":"Interner Fehler."}';
        }

        $response->getBody()->write($json);

        return $response
            ->withStatus($result->httpStatus)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
    }
}
