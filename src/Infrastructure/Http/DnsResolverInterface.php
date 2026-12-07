<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Schnittstelle für die DNS-Auflösung (ermöglicht deterministische SSRF-Tests ohne Netzwerk).
 */
interface DnsResolverInterface
{
    /**
     * Löst einen Hostnamen in IPv4- (A) und IPv6-Adressen (AAAA) auf.
     *
     * @return list<string>
     */
    public function resolve(string $host): array;
}
