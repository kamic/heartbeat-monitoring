<?php

declare(strict_types=1);

namespace App\Http;

use App\Config\BootstrapConfig;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Zentrale Richtlinie für Subdomain-Trennung, Pfad-Klassifizierung und sichere HTTPS-Erkennung.
 *
 * Wird gemeinsam von `HostIsolationMiddleware` und `SecurityHeadersMiddleware` genutzt,
 * damit Host-Entscheidungen konsistent und ohne Duplikate getroffen werden (ASVS V3.5.4, V4.1.2, V4.1.3).
 */
final readonly class HostPolicy
{
    /**
     * Pfad-Präfixe, die ausschließlich auf der Ping-/Cron-Subdomain zulässig sind (ADR-03).
     *
     * @var list<string>
     */
    private const array PING_OR_CRON_PREFIXES = [
        '/ping',
        '/api',
        '/webhook',
        '/cron',
    ];

    /**
     * Lokale Entwicklungs-Hosts, die im Single-Host-Modus außerhalb von Produktion erlaubt sind.
     *
     * @var list<string>
     */
    private const array DEV_LOCAL_HOSTS = [
        'localhost',
        '127.0.0.1',
        '::1',
        '[::1]',
    ];

    public function __construct(
        private BootstrapConfig $config,
    ) {
    }

    /**
     * Extrahiert den normalisierten Hostnamen (Kleinschreibung, ohne Port) aus der Anfrage.
     */
    public function resolveHost(ServerRequestInterface $request): string
    {
        $uriHost = strtolower(trim($request->getUri()->getHost()));
        if ($uriHost !== '') {
            return $uriHost;
        }

        $hostHeader = strtolower(trim($request->getHeaderLine('Host')));
        if ($hostHeader === '') {
            return '';
        }

        if (str_starts_with($hostHeader, '[')) {
            $closingBracket = strpos($hostHeader, ']');
            if ($closingBracket !== false) {
                return substr($hostHeader, 0, $closingBracket + 1);
            }

            return $hostHeader;
        }

        $stripped = preg_replace('/:\d+$/', '', $hostHeader);

        return is_string($stripped) ? $stripped : $hostHeader;
    }

    /**
     * Normalisiert führende mehrfache Slashes, um Pfad-Bypass-Versuche (z. B. `//ping/uuid`) zu verhindern.
     */
    public function normalizePath(string $path): string
    {
        if ($path === '') {
            return '/';
        }

        $normalized = preg_replace('#^/+#', '/', $path);
        if (!is_string($normalized)) {
            return '/';
        }

        return str_starts_with($normalized, '/') ? $normalized : '/' . $normalized;
    }

    /**
     * Prüft, ob ein Request-Pfad zu den Maschinen-Endpunkten (Heartbeat-Ping, Webhook, API, Cron) gehört.
     */
    public function isPingOrCronPath(string $path): bool
    {
        $normalized = strtolower($this->normalizePath($path));

        foreach (self::PING_OR_CRON_PREFIXES as $prefix) {
            if ($normalized === $prefix || str_starts_with($normalized, $prefix . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Bestimmt die Sicherheitszone der Anfrage (`Ui`, `Ping` oder `Unknown`).
     */
    public function resolveZone(ServerRequestInterface $request): HostZone
    {
        $host = $this->resolveHost($request);
        if ($host === '') {
            return HostZone::Unknown;
        }

        if (!$this->config->singleHostMode) {
            if ($host === $this->config->pingHost) {
                return HostZone::Ping;
            }

            if ($host === $this->config->uiHost) {
                return HostZone::Ui;
            }

            return HostZone::Unknown;
        }

        if (!$this->isAllowedSingleHost($host)) {
            return HostZone::Unknown;
        }

        return $this->isPingOrCronPath($request->getUri()->getPath())
            ? HostZone::Ping
            : HostZone::Ui;
    }

    /**
     * Prüft zuverlässig, ob die Verbindung per HTTPS eingegangen ist.
     *
     * OWASP ASVS 5.0.0 V4.1.3: Client-seitig fälschbare Proxy-Header wie `X-Forwarded-Proto`,
     * `X-Forwarded-Ssl` oder `Forwarded` werden NICHT blind vertraut. Es zählen ausschließlich
     * das PSR-7-URI-Schema sowie serverseitig gesetzte Apache/PHP-Server-Variablen.
     */
    public function isHttps(ServerRequestInterface $request): bool
    {
        if (strtolower($request->getUri()->getScheme()) === 'https') {
            return true;
        }

        $serverParams = $request->getServerParams();

        if (isset($serverParams['HTTPS']) && is_string($serverParams['HTTPS'])) {
            $httpsFlag = strtolower(trim($serverParams['HTTPS']));
            if ($httpsFlag !== '' && $httpsFlag !== 'off' && $httpsFlag !== '0') {
                return true;
            }
        }

        if (isset($serverParams['REQUEST_SCHEME']) && is_string($serverParams['REQUEST_SCHEME'])) {
            if (strtolower(trim($serverParams['REQUEST_SCHEME'])) === 'https') {
                return true;
            }
        }

        return false;
    }

    /**
     * Gibt den vertrauenswürdigen Hostnamen für HTTPS-Weiterleitungen der UI zurück.
     *
     * Verwendet im 2-Subdomain-Betrieb stets den konfigurierten `uiHost` und niemals
     * ungeprüfte Client-Header (Schutz vor Host-Header-Injection / Open Redirect).
     */
    public function getTrustedUiRedirectHost(ServerRequestInterface $request): string
    {
        if (!$this->config->singleHostMode) {
            return $this->config->uiHost;
        }

        $host = $this->resolveHost($request);

        return $this->isAllowedSingleHost($host) ? $host : $this->config->uiHost;
    }

    private function isAllowedSingleHost(string $host): bool
    {
        if ($host === $this->config->uiHost || $host === $this->config->pingHost) {
            return true;
        }

        return !$this->config->isProduction() && in_array($host, self::DEV_LOCAL_HOSTS, true);
    }
}
