<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Config\BootstrapConfig;
use App\Http\HostPolicy;
use App\Http\HostZone;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Setzt verbindliche HTTP-Sicherheitsheader auf jeder Antwort (auch bei Fehler- und Redirect-Antworten).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V3.4.1: HSTS mit mindestens 1 Jahr (`max-age=31536000; includeSubDomains`)
 * - V3.4.2: Keine offenen oder reflektierten CORS-Header (`Access-Control-Allow-Origin`)
 * - V3.4.3: Strikte Content-Security-Policy ohne `unsafe-inline`/`unsafe-eval`, mit `object-src 'none'` & `base-uri 'none'`
 * - V3.4.4: `X-Content-Type-Options: nosniff`
 * - V3.4.5: `Referrer-Policy: same-origin` auf der UI-Zone (null Leak inkl. Hostname an Drittparteien,
 *           erhält aber den echten `Origin`-Header bei HTML-`<form method="post">`-Submits statt `Origin: null`)
 *           sowie `no-referrer` auf der Ping-/Cron-Zone
 * - V3.4.6: Clickjacking-Schutz über CSP `frame-ancestors 'none'` (+ `X-Frame-Options: DENY` als Defense-in-Depth)
 * - V4.1.1: Expliziter `Content-Type` inkl. `charset=UTF-8` für Text-/XML-/HTML-Antworten mit Body
 * - V14.3.2: Anti-Caching über `Cache-Control: no-store, no-cache, must-revalidate`
 */
final readonly class SecurityHeadersMiddleware implements MiddlewareInterface
{
    public const string HSTS_HEADER_VALUE = 'max-age=31536000; includeSubDomains';

    public const string CACHE_CONTROL_NO_STORE = 'no-store, no-cache, must-revalidate';

    public const string PERMISSIONS_POLICY_VALUE = 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()';

    public const string UI_REFERRER_POLICY_VALUE = 'same-origin';

    public const string PING_REFERRER_POLICY_VALUE = 'no-referrer';

    public const string PING_CSP_VALUE = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

    public const string UI_CSP_BASE_VALUE = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'; frame-src 'none'; frame-ancestors 'none'";

    public function __construct(
        private BootstrapConfig $config,
        private HostPolicy $hostPolicy,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $response = $handler->handle($request);

        $zone = $this->hostPolicy->resolveZone($request);
        $isHttps = $this->hostPolicy->isHttps($request);

        $response = $response
            ->withoutHeader('X-Powered-By')
            ->withHeader('Content-Security-Policy', $this->buildCsp($zone))
            ->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('Referrer-Policy', $this->buildReferrerPolicy($zone))
            ->withHeader('X-Frame-Options', 'DENY')
            ->withHeader('Permissions-Policy', self::PERMISSIONS_POLICY_VALUE)
            ->withHeader('Cross-Origin-Opener-Policy', 'same-origin')
            ->withHeader('Cross-Origin-Embedder-Policy', 'require-corp')
            ->withHeader('Cross-Origin-Resource-Policy', 'same-origin')
            ->withHeader('Cache-Control', self::CACHE_CONTROL_NO_STORE);

        // ASVS V3.4.1: HSTS auf allen HTTPS- bzw. HTTPS-erzwungenen Antworten.
        if ($this->config->requireHttps || $isHttps) {
            $response = $response->withHeader('Strict-Transport-Security', self::HSTS_HEADER_VALUE);
        }

        return $this->ensureContentTypeWithCharset($request, $response);
    }

    private function buildCsp(HostZone $zone): string
    {
        if ($zone !== HostZone::Ui) {
            return self::PING_CSP_VALUE;
        }

        if ($this->config->requireHttps) {
            return self::UI_CSP_BASE_VALUE . '; upgrade-insecure-requests';
        }

        return self::UI_CSP_BASE_VALUE;
    }

    /**
     * OWASP ASVS V3.4.5 + WHATWG Fetch Spec:
     * `same-origin` verhindert jedes Referrer-Leak (inkl. Hostname) an Drittparteien,
     * stellt aber sicher, dass Browser bei Same-Origin-`<form method="post">`-Submits
     * den echten `Origin`-Header statt `Origin: null` senden.
     */
    private function buildReferrerPolicy(HostZone $zone): string
    {
        return $zone === HostZone::Ui
            ? self::UI_REFERRER_POLICY_VALUE
            : self::PING_REFERRER_POLICY_VALUE;
    }

    /**
     * Stellt gemäß OWASP ASVS V4.1.1 sicher, dass jede Antwort mit Body einen
     * passenden `Content-Type` und bei Text-/XML-Medientypen `charset=UTF-8` besitzt.
     */
    private function ensureContentTypeWithCharset(
        ServerRequestInterface $request,
        ResponseInterface $response,
    ): ResponseInterface {
        $status = $response->getStatusCode();
        if ($status === 204 || $status === 304 || strtoupper($request->getMethod()) === 'HEAD') {
            return $response;
        }

        $bodySize = $response->getBody()->getSize();
        $hasBody = $bodySize === null || $bodySize > 0;
        if (!$hasBody) {
            return $response;
        }

        $contentType = trim($response->getHeaderLine('Content-Type'));
        if ($contentType === '') {
            return $response->withHeader('Content-Type', 'text/plain; charset=UTF-8');
        }

        if (stripos($contentType, 'charset=') !== false) {
            return $response;
        }

        $mediaType = strtolower(trim(explode(';', $contentType, 2)[0]));
        if (
            str_starts_with($mediaType, 'text/')
            || $mediaType === 'application/xml'
            || str_ends_with($mediaType, '+xml')
        ) {
            return $response->withHeader('Content-Type', $contentType . '; charset=UTF-8');
        }

        return $response;
    }
}
