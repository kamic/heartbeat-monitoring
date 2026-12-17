<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Http\HostPolicy;
use App\Http\HostZone;
use App\Infrastructure\Logging\AuditLogger;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Schützt alle zustandsändernden UI-Anfragen gegen Cross-Site Request Forgery (ASVS V3.5.1 & V3.5.3).
 *
 * Mehrschichtige Prüfung für alle nicht-sicheren HTTP-Methoden (`POST`, `PUT`, `PATCH`, `DELETE`):
 * 1. `Sec-Fetch-Site`-Prüfung (sofern vom Browser gesendet: ausschließlich `same-origin`)
 * 2. `Origin`-Header-Prüfung gegen den eigenen Hostnamen & HTTPS-Pflicht
 * 3. Synchronizer-Token-Vergleich in konstanter Zeit (`hash_equals`) aus `X-CSRF-Token`-Header
 *    oder Formularfeld `_csrf` gegen das serverseitige Session- bzw. Pre-Login-CSRF-Token
 */
final readonly class CsrfMiddleware implements MiddlewareInterface
{
    public const string HEADER_NAME = 'X-CSRF-Token';
    public const string FORM_FIELD_NAME = '_csrf';

    /**
     * Sichere (lesende) HTTP-Methoden gemäß RFC 9110 / ASVS V3.5.3.
     *
     * @var list<string>
     */
    private const array SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    public function __construct(
        private BootstrapConfig $config,
        private HostPolicy $hostPolicy,
        private ResponseFactoryInterface $responseFactory,
        private AuditLogger $auditLogger,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($this->hostPolicy->resolveZone($request) !== HostZone::Ui) {
            return $handler->handle($request);
        }

        if (in_array(strtoupper($request->getMethod()), self::SAFE_METHODS, true)) {
            return $handler->handle($request);
        }

        // 1. Sec-Fetch-Site-Prüfung (ASVS V3.5.3)
        $secFetchSite = strtolower(trim($request->getHeaderLine('Sec-Fetch-Site')));
        if ($secFetchSite !== '' && $secFetchSite !== 'same-origin') {
            return $this->reject($request, 'sec_fetch_site_mismatch', ['sec_fetch_site' => $secFetchSite]);
        }

        // 2. Origin-Header-Prüfung (Defense-in-Depth gegen Cross-Origin-POSTs)
        $origin = trim($request->getHeaderLine('Origin'));
        if ($origin !== '' && !$this->isSameOrigin($request, $origin)) {
            return $this->reject($request, 'origin_mismatch', ['origin' => $origin]);
        }

        // 3. Synchronizer-Token-Prüfung in konstanter Zeit (ASVS V3.5.1)
        $expectedToken = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);
        if (!is_string($expectedToken) || preg_match('/^[0-9a-f]{64}$/', $expectedToken) !== 1) {
            return $this->reject($request, 'missing_expected_token');
        }

        $submittedToken = $this->extractSubmittedToken($request);
        if ($submittedToken === null || !hash_equals($expectedToken, $submittedToken)) {
            return $this->reject($request, 'token_mismatch');
        }

        return $handler->handle($request);
    }

    private function extractSubmittedToken(ServerRequestInterface $request): ?string
    {
        $headerToken = trim($request->getHeaderLine(self::HEADER_NAME));
        if ($headerToken !== '') {
            return $headerToken;
        }

        $parsedBody = $request->getParsedBody();
        if (is_array($parsedBody) && is_string($parsedBody[self::FORM_FIELD_NAME] ?? null)) {
            $bodyToken = trim($parsedBody[self::FORM_FIELD_NAME]);
            if ($bodyToken !== '') {
                return $bodyToken;
            }
        }

        return null;
    }

    private function isSameOrigin(ServerRequestInterface $request, string $origin): bool
    {
        if (strtolower($origin) === 'null') {
            return false;
        }

        $parsed = parse_url($origin);
        if (!is_array($parsed)) {
            return false;
        }

        $originScheme = strtolower($parsed['scheme'] ?? '');
        $originHost = strtolower(trim($parsed['host'] ?? ''));

        if ($originHost === '' || $originHost !== $this->hostPolicy->resolveHost($request)) {
            return false;
        }

        if ($this->config->requireHttps && $originScheme !== 'https') {
            return false;
        }

        $effectiveRequestScheme = $this->config->requireHttps ? 'https' : strtolower($request->getUri()->getScheme());
        $defaultRequestPort = $effectiveRequestScheme === 'https' ? 443 : ($effectiveRequestScheme === 'http' ? 80 : null);
        $defaultOriginPort = $originScheme === 'https' ? 443 : ($originScheme === 'http' ? 80 : null);
        $effectiveRequestPort = $request->getUri()->getPort() ?? $defaultRequestPort;
        $effectiveOriginPort = $parsed['port'] ?? $defaultOriginPort;
        if ($effectiveRequestPort !== null && $effectiveOriginPort !== null && $effectiveRequestPort !== $effectiveOriginPort) {
            return false;
        }

        return true;
    }

    /**
     * @param array<string, mixed> $details
     */
    private function reject(ServerRequestInterface $request, string $reason, array $details = []): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $actorUserId = $user instanceof User ? $user->getId() : null;
        $serverParams = $request->getServerParams();
        $ipAddress = is_string($serverParams['REMOTE_ADDR'] ?? null) ? $serverParams['REMOTE_ADDR'] : null;

        $this->auditLogger->log(
            eventType: 'security.csrf_rejected',
            severity: AuditSeverity::Warning,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'http_request',
            targetId: $request->getMethod() . ' ' . $request->getUri()->getPath(),
            details: array_merge(['reason' => $reason], $details),
        );

        $message = 'Ungültige oder abgelaufene Sicherheitsanfrage (CSRF). Bitte Seite neu laden.';
        $accept = strtolower($request->getHeaderLine('Accept'));

        if (str_contains($accept, 'application/json') && !str_contains($accept, 'text/html')) {
            $payload = json_encode(['error' => $message, 'status' => 403], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            $response = $this->responseFactory
                ->createResponse(403)
                ->withHeader('Content-Type', 'application/json; charset=UTF-8');
            $response->getBody()->write($payload !== false ? $payload : '{"error":"CSRF-Fehler","status":403}');

            return $response;
        }

        $response = $this->responseFactory
            ->createResponse(403)
            ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        $response->getBody()->write($message);

        return $response;
    }
}
