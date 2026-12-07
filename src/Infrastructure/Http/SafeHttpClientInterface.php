<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Schnittstelle des zentralen SSRF-gehärteten Outbound-HTTP-Clients (ASVS V1.3.6, V12.3.1, V12.3.2, V13.2.4, V15.3.2).
 */
interface SafeHttpClientInterface
{
    /**
     * Prüft URL, Protokoll, Port, Domain-Allowlist sowie DNS/IP-Bereiche gegen SSRF.
     *
     * @param list<string>|null $allowedHosts Optionale strikte Host-Allowlist (ASVS V13.2.4)
     */
    public function validateUrl(string $url, ?array $allowedHosts = null): ValidatedTarget;

    /**
     * @param array<string, string> $headers
     * @param list<string>|null $allowedHosts
     */
    public function request(
        string $method,
        string $url,
        array $headers = [],
        ?string $body = null,
        ?array $allowedHosts = null,
        int $connectTimeoutSeconds = 3,
        int $timeoutSeconds = 5,
    ): HttpResponse;

    /**
     * @param array<string, string> $headers
     * @param list<string>|null $allowedHosts
     */
    public function get(
        string $url,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse;

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     * @param list<string>|null $allowedHosts
     */
    public function postJson(
        string $url,
        array $payload,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse;

    /**
     * @param array<string, string> $fields
     * @param array<string, string> $headers
     * @param list<string>|null $allowedHosts
     */
    public function postForm(
        string $url,
        array $fields,
        array $headers = [],
        ?array $allowedHosts = null,
    ): HttpResponse;
}
