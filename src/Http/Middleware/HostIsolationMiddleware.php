<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Config\BootstrapConfig;
use App\Http\HostPolicy;
use App\Http\HostZone;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Erzwingt die strikte Trennung zwischen UI-Subdomain und Ping-/Cron-Subdomain (ADR-03).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V3.5.4: Origin- und Host-Isolation zwischen UI und Maschinen-Endpunkten
 * - V4.1.2: Kein HTTP→HTTPS-Redirect auf Ping-/Cron-Endpunkten (stattdessen HTTP 426 Upgrade Required);
 *           automatischer HTTP→HTTPS-Redirect ausschließlich für benutzerseitige UI-Endpunkte
 * - V4.1.3: Keine blinde Vertrauensstellung für clientseitig fälschbare `X-Forwarded-*`-Header
 * - V13.4.4: Ablehnung unsicherer HTTP-Methoden (`TRACE`, `TRACK`) mit HTTP 405
 * - ADR-03: Ping-/Cron-Subdomain setzt niemals `Set-Cookie`-Header
 */
final readonly class HostIsolationMiddleware implements MiddlewareInterface
{
    public const string ATTRIBUTE_HOST_ZONE = 'app.host_zone';

    /**
     * @var list<string>
     */
    private const array BLOCKED_METHODS = ['TRACE', 'TRACK'];

    public function __construct(
        private BootstrapConfig $config,
        private HostPolicy $hostPolicy,
        private ResponseFactoryInterface $responseFactory,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        // ASVS V13.4.4: HTTP TRACE / TRACK als Defense-in-Depth auch in PHP ablehnen.
        if (in_array(strtoupper($request->getMethod()), self::BLOCKED_METHODS, true)) {
            return $this->createPlainTextResponse(405, 'Methode nicht zulässig.');
        }

        $zone = $this->hostPolicy->resolveZone($request);
        if ($zone === HostZone::Unknown) {
            return $this->createPlainTextResponse(404, 'Nicht gefunden.');
        }

        $path = $this->hostPolicy->normalizePath($request->getUri()->getPath());
        $isPingOrCronPath = $this->hostPolicy->isPingOrCronPath($path);
        $isHttps = $this->hostPolicy->isHttps($request);

        if ($zone === HostZone::Ping) {
            // ASVS V4.1.2: Auf der Ping-/Cron-Subdomain niemals auf HTTPS weiterleiten,
            // sondern Klartext-Anfragen hart mit 426 Upgrade Required ablehnen.
            if ($this->config->requireHttps && !$isHttps) {
                return $this->createPlainTextResponse(426, 'HTTPS erforderlich.')
                    ->withHeader('Upgrade', 'TLS/1.2')
                    ->withHeader('Connection', 'Upgrade');
            }

            // ASVS V3.5.4: UI-Routen sind auf der Ping-/Cron-Subdomain strikt gesperrt.
            if (!$isPingOrCronPath) {
                return $this->createPlainTextResponse(404, 'Nicht gefunden.');
            }

            $response = $handler->handle($request->withAttribute(self::ATTRIBUTE_HOST_ZONE, HostZone::Ping));

            // ADR-03: Ping-/Cron-Subdomain darf niemals Session- oder sonstige Cookies setzen.
            return $response->withoutHeader('Set-Cookie');
        }

        // Zone === HostZone::Ui:
        // ASVS V3.5.4: Im 2-Subdomain-Betrieb sind Ping-/Cron-Routen auf dem UI-Host gesperrt.
        if (!$this->config->singleHostMode && $isPingOrCronPath) {
            return $this->createPlainTextResponse(404, 'Nicht gefunden.');
        }

        // ASVS V4.1.2: Benutzerseitige UI-Endpunkte dürfen automatisch auf HTTPS umleiten.
        if ($this->config->requireHttps && !$isHttps) {
            $targetHost = $this->hostPolicy->getTrustedUiRedirectHost($request);
            $safePath = str_replace(["\r", "\n"], '', $path);
            $query = str_replace(["\r", "\n"], '', $request->getUri()->getQuery());
            $location = 'https://' . $targetHost . $safePath . ($query !== '' ? '?' . $query : '');

            $method = strtoupper($request->getMethod());
            $statusCode = ($method === 'GET' || $method === 'HEAD') ? 301 : 308;

            return $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Location', $location)
                ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        }

        return $handler->handle($request->withAttribute(self::ATTRIBUTE_HOST_ZONE, HostZone::Ui));
    }

    private function createPlainTextResponse(int $statusCode, string $message): ResponseInterface
    {
        $response = $this->responseFactory
            ->createResponse($statusCode)
            ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        $response->getBody()->write($message);

        return $response;
    }
}
