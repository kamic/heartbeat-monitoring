<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Produktive DNS-Auflösung über PHP-Systemfunktionen (A- und AAAA-Records).
 */
final class NativeDnsResolver implements DnsResolverInterface
{
    public function resolve(string $host): array
    {
        $ips = [];

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (is_string($record['ip'] ?? null) && $record['ip'] !== '') {
                    $ips[] = $record['ip'];
                } elseif (is_string($record['ipv6'] ?? null) && $record['ipv6'] !== '') {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        if ($ips === []) {
            $fallback = @gethostbynamel($host);
            if (is_array($fallback)) {
                foreach ($fallback as $ip) {
                    if ($ip !== '') {
                        $ips[] = $ip;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }
}
