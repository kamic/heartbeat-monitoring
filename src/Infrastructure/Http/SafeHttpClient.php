<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

use App\Infrastructure\Logging\LogSanitizer;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Zentraler, SSRF-gehärteter Outbound-HTTP-Client für alle ausgehenden Aufrufe.
 *
 * Wird von Benachrichtigungs-Adaptern (Pushover, ntfy, Telegram, Gotify, Discord,
 * Slack, Webhook), Outbound-Watchdog und optionaler HIBP-Prüfung genutzt.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.6: Striktes SSRF-Verbot (nur HTTPS, Port-Allowlist, kein Userinfo, kein Private/Reserved-IPv4/IPv6, DNS-Pinning)
 * - V12.3.1 / V12.3.2: Ausschließlich TLS >= 1.2 mit Zertifikats- & Hostname-Prüfung
 * - V13.2.4: Optionale explizite Host-Allowlist für feste Dienst-APIs
 * - V15.3.2: Keine HTTP-Redirects (weder cURL-Follow noch Akzeptanz von 3xx-Antworten)
 */
final readonly class SafeHttpClient implements SafeHttpClientInterface
{
    public const int DEFAULT_CONNECT_TIMEOUT_SECONDS = 3;
    public const int DEFAULT_TIMEOUT_SECONDS = 5;
    public const int MAX_TIMEOUT_SECONDS = 15;
    public const int DEFAULT_MAX_RESPONSE_BYTES = 1_048_576; // 1 MiB

    /**
     * Erlaubte HTTP-Methoden für ausgehende Aufrufe.
     *
     * @var list<string>
     */
    private const array ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'PROPFIND'];

    /**
     * Blockierte lokale/interne Domain-Suffixe (noch vor DNS-Auflösung).
     *
     * @var list<string>
     */
    private const array BLOCKED_HOST_SUFFIXES = [
        '.localhost',
        '.local',
        '.internal',
        '.localdomain',
        '.home.arpa',
    ];

    /**
     * @param non-empty-list<int> $allowedPorts Standardmäßig nur Port 443 (optional z. B. [443, 8443])
     */
    public function __construct(
        private DnsResolverInterface $dnsResolver,
        private HttpTransportInterface $transport,
        private ?LoggerInterface $logger = null,
        private array $allowedPorts = [443],
        private int $maxResponseBytes = self::DEFAULT_MAX_RESPONSE_BYTES,
    ) {
    }

    /**
     * Prüft URL, Schema, Userinfo, Host-Allowlist, Port sowie sämtliche aufgelösten IP-Adressen.
     *
     * @param list<string>|null $allowedHosts
     */
    public function validateUrl(string $url, ?array $allowedHosts = null): ValidatedTarget
    {
        $trimmedUrl = trim($url);
        if ($trimmedUrl === '' || preg_match('/[\x00-\x1F\x7F\s]/', $trimmedUrl) === 1) {
            throw new SafeHttpException('Ungültige Ziel-URL (Steuerzeichen oder Leerzeichen enthalten).');
        }

        $parts = parse_url($trimmedUrl);
        if (!is_array($parts)) {
            throw new SafeHttpException('Ziel-URL konnte nicht geparst werden.');
        }

        // ASVS V12.3.1 & V1.3.6: Ausschließlich HTTPS zulassen.
        $scheme = strtolower($parts['scheme'] ?? '');
        if ($scheme !== 'https') {
            $this->logBlockedAttempt('unsupported_scheme', $trimmedUrl, ['scheme' => $scheme]);

            throw new SafeHttpException('Nur verschlüsselte HTTPS-URLs sind zulässig.');
        }

        // Eingebettete Zugangsdaten (`user:pass@host`) verbieten (Parser-Confusion-Schutz).
        if (isset($parts['user']) || isset($parts['pass'])) {
            $this->logBlockedAttempt('userinfo_not_allowed', $trimmedUrl);

            throw new SafeHttpException('Zugangsdaten in der URL (user:pass@host) sind nicht zulässig.');
        }

        $rawHost = isset($parts['host']) ? strtolower(trim($parts['host'])) : '';
        if ($rawHost === '') {
            throw new SafeHttpException('Ziel-URL enthält keinen gültigen Hostnamen.');
        }

        // Backslash-Tricks im Hostnamen verhindern.
        if (str_contains($rawHost, '\\') || str_ends_with($rawHost, '.')) {
            throw new SafeHttpException('Ungültiger Hostname in Ziel-URL.');
        }

        $port = $parts['port'] ?? 443;
        if (!in_array($port, $this->allowedPorts, true)) {
            $this->logBlockedAttempt('blocked_port', $trimmedUrl, ['port' => $port]);

            throw new SafeHttpException(sprintf('Ziel-Port %d ist nicht zulässig.', $port));
        }

        // Optionale strikte Domain-Allowlist (ASVS V13.2.4) prüfen.
        $normalizedHost = rtrim($rawHost, '.');
        $unbracketedHost = trim($normalizedHost, '[]');
        if ($allowedHosts !== null) {
            $normalizedAllowlist = array_map(
                static fn (string $allowed): string => strtolower(trim($allowed)),
                $allowedHosts,
            );
            if (!in_array($unbracketedHost, $normalizedAllowlist, true)) {
                $this->logBlockedAttempt('host_not_allowlisted', $trimmedUrl, ['host' => $unbracketedHost]);

                throw new SafeHttpException('Ziel-Host ist nicht in der zulässigen Allowlist enthalten.');
            }
        }

        // Offensichtlich interne Hostnamen vor DNS-Auflösung ablehnen.
        if ($this->isBlockedHostname($unbracketedHost)) {
            $this->logBlockedAttempt('blocked_hostname', $trimmedUrl, ['host' => $unbracketedHost]);

            throw new SafeHttpException('Interne oder lokale Ziel-Hosts sind nicht zulässig.');
        }

        // Obfuskierte numerische IP-Notation (z. B. `2130706433`, `0x7f000001`, `0177.0.0.1`) ablehnen.
        if ($this->isObfuscatedNumericHost($unbracketedHost)) {
            $this->logBlockedAttempt('obfuscated_ip_host', $trimmedUrl, ['host' => $unbracketedHost]);

            throw new SafeHttpException('Obfuskierte IP-Adressformate sind nicht zulässig.');
        }

        // Fall 1: Direkte IPv4-/IPv6-Literal-Adresse.
        if (filter_var($unbracketedHost, FILTER_VALIDATE_IP) !== false) {
            if (!IpAddressValidator::isPublicRoutableIp($unbracketedHost)) {
                $this->logBlockedAttempt('blocked_ip_literal', $trimmedUrl, ['ip' => $unbracketedHost]);

                throw new SafeHttpException('Private oder reservierte IP-Adressen sind als Ziel nicht zulässig.');
            }

            return new ValidatedTarget(
                url: $trimmedUrl,
                host: $normalizedHost,
                port: $port,
                pinnedIp: $unbracketedHost,
                resolvedIps: [$unbracketedHost],
            );
        }

        // Fall 2: Hostname -> DNS vorab auflösen und ALLE zurückgegebenen IPs prüfen.
        $resolvedIps = $this->dnsResolver->resolve($unbracketedHost);
        if ($resolvedIps === []) {
            $this->logBlockedAttempt('dns_resolution_empty', $trimmedUrl, ['host' => $unbracketedHost]);

            throw new SafeHttpException('Ziel-Host konnte nicht per DNS aufgelöst werden.');
        }

        foreach ($resolvedIps as $ip) {
            if (!IpAddressValidator::isPublicRoutableIp($ip)) {
                $this->logBlockedAttempt('blocked_resolved_ip', $trimmedUrl, ['host' => $unbracketedHost, 'ip' => $ip]);

                throw new SafeHttpException('Ziel-Host löst auf eine private oder reservierte IP-Adresse auf.');
            }
        }

        return new ValidatedTarget(
            url: $trimmedUrl,
            host: $unbracketedHost,
            port: $port,
            pinnedIp: $resolvedIps[0],
            resolvedIps: $resolvedIps,
        );
    }

    public function request(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
        ?array $allowedHosts = null,
        int $connectTimeoutSeconds = self::DEFAULT_CONNECT_TIMEOUT_SECONDS,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
    ): HttpResponse {
        $normalizedMethod = strtoupper(trim($method));
        if (!in_array($normalizedMethod, self::ALLOWED_METHODS, true)) {
            throw new SafeHttpException('Nicht unterstützte HTTP-Methode für ausgehende Anfrage.');
        }

        $validatedHeaders = $this->validateHeaders($headers);
        $target = $this->validateUrl($url, $allowedHosts);

        $safeConnectTimeout = max(1, min($connectTimeoutSeconds, self::MAX_TIMEOUT_SECONDS));
        $safeTimeout = max($safeConnectTimeout, min($timeoutSeconds, self::MAX_TIMEOUT_SECONDS));

        $transportRequest = new HttpTransportRequest(
            method: $normalizedMethod,
            target: $target,
            headers: $validatedHeaders,
            body: $body,
            connectTimeoutSeconds: $safeConnectTimeout,
            timeoutSeconds: $safeTimeout,
            maxResponseBytes: $this->maxResponseBytes,
        );

        try {
            $response = $this->transport->send($transportRequest);
        } catch (SafeHttpException $exception) {
            $this->logBlockedAttempt('transport_failed', $target->url, [
                'host' => $target->host,
                'reason' => $exception->getMessage(),
            ]);

            throw $exception;
        } catch (Throwable $exception) {
            $this->logBlockedAttempt('transport_unexpected_error', $target->url, [
                'host' => $target->host,
                'error_class' => $exception::class,
            ]);

            throw new SafeHttpException('Ausgehende HTTPS-Anfrage fehlgeschlagen.', 0, $exception);
        }

        // ASVS V15.3.2: Weiterleitungen (3xx) weder automatisch verfolgen noch als gültige Antwort akzeptieren.
        if ($response->statusCode >= 300 && $response->statusCode < 400) {
            $this->logBlockedAttempt('redirect_rejected', $target->url, [
                'host' => $target->host,
                'status_code' => $response->statusCode,
            ]);

            throw new SafeHttpException(sprintf(
                'HTTP-Weiterleitungen (Status %d) sind für ausgehende Anfragen nicht zulässig.',
                $response->statusCode,
            ));
        }

        return $response;
    }

    public function get(
        string $url,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse {
        return $this->request('GET', $url, $headers, null, $allowedHosts);
    }

    public function postJson(
        string $url,
        array $payload,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            throw new SafeHttpException('JSON-Payload konnte nicht serialisiert werden.');
        }

        $headers['Content-Type'] = 'application/json; charset=UTF-8';

        return $this->request('POST', $url, $headers, $encoded, $allowedHosts);
    }

    public function postForm(
        string $url,
        array $fields,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse {
        $headers['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';

        return $this->request('POST', $url, $headers, http_build_query($fields), $allowedHosts);
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array<string, string>
     */
    private function validateHeaders(array $headers): array
    {
        $clean = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/^[A-Za-z0-9-]+$/', $name) !== 1) {
                throw new SafeHttpException('Ungültiger ausgehender HTTP-Headername.');
            }

            if (preg_match('/[\r\n\x00]/', $value) === 1) {
                throw new SafeHttpException('HTTP-Headerwert enthält unzulässige Steuerzeichen.');
            }

            $clean[$name] = trim($value);
        }

        return $clean;
    }

    private function isBlockedHostname(string $host): bool
    {
        if ($host === 'localhost') {
            return true;
        }

        foreach (self::BLOCKED_HOST_SUFFIXES as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return true;
            }
        }

        return false;
    }

    private function isObfuscatedNumericHost(string $host): bool
    {
        // Rein dezimal (`2130706433`) oder hexadezimal (`0x7f000001`)
        if (preg_match('/^(?:\d+|0x[0-9a-f]+)$/i', $host) === 1) {
            return true;
        }

        // Verkürzte IPv4 (`127.1`, `127.0.1`) oder oktale/hexadezimale Oktette (`0177.0.0.1`, `0x7f.0.0.1`)
        if (preg_match('/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$/i', $host) === 1) {
            $octets = explode('.', $host);
            if (count($octets) !== 4) {
                return true;
            }

            foreach ($octets as $octet) {
                if (str_starts_with(strtolower($octet), '0x')) {
                    return true;
                }
                if (strlen($octet) > 1 && str_starts_with($octet, '0')) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $context
     */
    private function logBlockedAttempt(string $reason, string $url, array $context = []): void
    {
        if ($this->logger === null) {
            return;
        }

        // URL-Pfad/Query könnte Tokens enthalten (z. B. Watchdog/Webhook) -> nur Schema+Host loggen!
        $parts = parse_url($url);
        $safeUrlHint = is_array($parts)
            ? sprintf('%s://%s', $parts['scheme'] ?? '', $parts['host'] ?? '')
            : '[invalid-url]';

        $this->logger->warning('outbound_http.' . $reason, LogSanitizer::sanitizeContext(array_merge([
            'target' => $safeUrlHint,
        ], $context)));
    }
}
