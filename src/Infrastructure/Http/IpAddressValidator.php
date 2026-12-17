<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Strikte binäre CIDR-Prüfung gegen private, lokale, reservierte und spezielle IPv4-/IPv6-Bereiche.
 *
 * Verhindert SSRF-Angriffe auf Loopback (`127.0.0.0/8`, `::1`), RFC-1918-Netze (`10/8`, `172.16/12`,
 * `192.168/16`), Link-Local/Cloud-Metadata (`169.254/16`, `fe80::/10`), CGNAT (`100.64/10`),
 * IPv4-mapped IPv6 (`::ffff:0:0/96`), NAT64, Multicast und nicht geroutete Netze (ASVS V1.3.6).
 */
final class IpAddressValidator
{
    /**
     * @var list<array{0: string, 1: int}>
     */
    private const array BLOCKED_IPV4_CIDRS = [
        ['0.0.0.0', 8],          // "This" network (RFC 1122)
        ['10.0.0.0', 8],         // Private-Use (RFC 1918)
        ['100.64.0.0', 10],      // Shared Address Space / CGNAT (RFC 6598)
        ['127.0.0.0', 8],        // Loopback (RFC 1122)
        ['169.254.0.0', 16],     // Link-Local / Cloud Metadata (RFC 3927)
        ['172.16.0.0', 12],      // Private-Use (RFC 1918)
        ['192.0.0.0', 24],       // IETF Protocol Assignments
        ['192.0.2.0', 24],       // TEST-NET-1 (RFC 5737)
        ['192.88.99.0', 24],     // 6to4 Relay Anycast
        ['192.168.0.0', 16],     // Private-Use (RFC 1918)
        ['198.18.0.0', 15],      // Benchmarking (RFC 2544)
        ['198.51.100.0', 24],    // TEST-NET-2 (RFC 5737)
        ['203.0.113.0', 24],     // TEST-NET-3 (RFC 5737)
        ['224.0.0.0', 4],        // Multicast (RFC 5771)
        ['240.0.0.0', 4],        // Reserved / Broadcast (RFC 1112)
    ];

    /**
     * @var list<array{0: string, 1: int}>
     */
    private const array BLOCKED_IPV6_CIDRS = [
        ['::', 96],              // Unspecified, Loopback (::1) & veraltete IPv4-kompatible Adressen (RFC 4291)
        ['::ffff:0:0', 96],      // IPv4-mapped IPv6 (verhindert IPv4-in-IPv6-Bypass)
        ['::ffff:0:0:0', 96],    // IPv4-translated IPv6 (RFC 2765)
        ['64:ff9b::', 96],       // IPv4/IPv6 Translation (RFC 6052)
        ['64:ff9b:1::', 48],     // Local-Use IPv4/IPv6 Translation (RFC 8215)
        ['100::', 64],           // Discard-Only (RFC 6666)
        ['2001::', 32],          // Teredo
        ['2001:db8::', 32],      // Documentation (RFC 3849)
        ['2002::', 16],          // 6to4 (kann private IPv4 einbetten)
        ['fc00::', 7],           // Unique Local Address (RFC 4193)
        ['fe80::', 10],          // Link-Local Unicast (RFC 4291)
        ['fec0::', 10],          // Veraltete Site-Local-Adressen (RFC 3879)
        ['ff00::', 8],           // Multicast (RFC 4291)
    ];

    /**
     * Prüft, ob eine IP-Adresse eine gültige, öffentlich routbare IPv4- oder IPv6-Adresse ist.
     */
    public static function isPublicRoutableIp(string $ip): bool
    {
        $trimmed = trim($ip);
        if ($trimmed === '') {
            return false;
        }

        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return !self::matchesAnyCidr($trimmed, self::BLOCKED_IPV4_CIDRS, 4);
        }

        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return !self::matchesAnyCidr($trimmed, self::BLOCKED_IPV6_CIDRS, 16);
        }

        return false;
    }

    /**
     * @param list<array{0: string, 1: int}> $cidrs
     */
    private static function matchesAnyCidr(string $ip, array $cidrs, int $expectedBytes): bool
    {
        $ipBin = inet_pton($ip);
        if ($ipBin === false || strlen($ipBin) !== $expectedBytes) {
            return true;
        }

        foreach ($cidrs as [$network, $prefixLength]) {
            $netBin = inet_pton($network);
            if ($netBin === false || strlen($netBin) !== $expectedBytes) {
                continue;
            }

            if (self::inCidr($ipBin, $netBin, $prefixLength)) {
                return true;
            }
        }

        return false;
    }

    private static function inCidr(string $ipBin, string $netBin, int $prefixLength): bool
    {
        $fullBytes = intdiv($prefixLength, 8);
        $remainingBits = $prefixLength % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;

        return (ord($ipBin[$fullBytes]) & $mask) === (ord($netBin[$fullBytes]) & $mask);
    }
}
