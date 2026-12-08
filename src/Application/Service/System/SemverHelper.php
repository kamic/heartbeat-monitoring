<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Domain\Enum\ComponentUpdateType;

/**
 * Deterministische Pure-PHP-SemVer-Hilfsklasse für Versionsvergleiche,
 * Update-Klassifizierung (`major`/`minor`/`patch`) und Packagist-Advisory-Constraints (ADR-14).
 */
final class SemverHelper
{
    /**
     * Normalisiert eine Versionsangabe (z. B. `v4.16.1`, `8.5.4`, `4.16.1.0`, `3.2`) in `X.Y.Z` (ggf. mit Pre-Release-Suffix).
     */
    public static function normalize(string $version): ?string
    {
        $trimmed = trim($version);
        if ($trimmed === '' || strlen($trimmed) > 64) {
            return null;
        }

        // Dev-Branches (z. B. `dev-main`, `1.x-dev`) sind keine stabilen SemVer-Versionen.
        if (str_starts_with(strtolower($trimmed), 'dev-') || str_ends_with(strtolower($trimmed), '-dev')) {
            return null;
        }

        if (str_starts_with($trimmed, 'v') || str_starts_with($trimmed, 'V')) {
            $trimmed = substr($trimmed, 1);
        }

        // Build-Metadaten (`+...`) entfernen
        $plusPos = strpos($trimmed, '+');
        if ($plusPos !== false) {
            $trimmed = substr($trimmed, 0, $plusPos);
        }

        if (preg_match('/^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/', $trimmed, $matches) !== 1) {
            return null;
        }

        $major = (int) $matches[1];
        $minor = (int) $matches[2];
        $patch = isset($matches[3]) && $matches[3] !== '' ? (int) $matches[3] : 0;
        $prerelease = isset($matches[5]) ? strtolower($matches[5]) : null;

        $base = sprintf('%d.%d.%d', $major, $minor, $patch);

        return $prerelease !== null ? $base . '-' . $prerelease : $base;
    }

    /**
     * Zerlegt eine stabile oder Pre-Release-Version in ihre Hauptkomponenten.
     *
     * @return array{major: int, minor: int, patch: int, isPrerelease: bool, normalized: string}|null
     */
    public static function parse(string $version): ?array
    {
        $normalized = self::normalize($version);
        if ($normalized === null) {
            return null;
        }

        $dashPos = strpos($normalized, '-');
        $isPrerelease = $dashPos !== false;
        $core = $isPrerelease ? substr($normalized, 0, $dashPos) : $normalized;
        $parts = explode('.', $core);
        if (count($parts) !== 3) {
            return null;
        }

        return [
            'major' => (int) $parts[0],
            'minor' => (int) $parts[1],
            'patch' => (int) $parts[2],
            'isPrerelease' => $isPrerelease,
            'normalized' => $normalized,
        ];
    }

    /**
     * Prüft, ob eine Version stabil (ohne Pre-Release-/Dev-Suffix) ist.
     */
    public static function isStable(string $version): bool
    {
        $parsed = self::parse($version);

        return $parsed !== null && !$parsed['isPrerelease'];
    }

    /**
     * Vergleicht zwei normalisierbare SemVer-Versionen (-1, 0, 1).
     */
    public static function compare(string $a, string $b): int
    {
        $normA = self::normalize($a) ?? $a;
        $normB = self::normalize($b) ?? $b;

        return version_compare($normA, $normB);
    }

    /**
     * Klassifiziert den Update-Typ von `$installed` auf `$latest` (`major`, `minor`, `patch` oder `null` falls nicht neuer).
     */
    public static function classifyUpdate(string $installed, string $latest): ?ComponentUpdateType
    {
        $parsedInstalled = self::parse($installed);
        $parsedLatest = self::parse($latest);

        if ($parsedInstalled === null || $parsedLatest === null) {
            return null;
        }

        if (self::compare($parsedLatest['normalized'], $parsedInstalled['normalized']) <= 0) {
            return null;
        }

        if ($parsedLatest['major'] > $parsedInstalled['major']) {
            return ComponentUpdateType::Major;
        }

        if ($parsedLatest['minor'] > $parsedInstalled['minor']) {
            return ComponentUpdateType::Minor;
        }

        return ComponentUpdateType::Patch;
    }

    /**
     * Prüft, ob `$installedVersion` innerhalb eines Packagist-Advisory-Versionsbereichs liegt
     * (z. B. `>=4.0,<4.16.2`, `<8.2.1`, `>=1.0,<1.5.0|>=2.0,<2.3.1`).
     */
    public static function matchesAffectedRange(string $installedVersion, string $affectedVersions): bool
    {
        $normalizedInstalled = self::normalize($installedVersion);
        if ($normalizedInstalled === null) {
            return false;
        }

        $trimmedRange = trim($affectedVersions);
        if ($trimmedRange === '' || strlen($trimmedRange) > 512) {
            return false;
        }

        // ODER-Gruppen (`||` oder `|`)
        $orGroups = preg_split('/\|\|?/', $trimmedRange);
        if (!is_array($orGroups)) {
            return false;
        }

        foreach ($orGroups as $group) {
            $group = trim($group);
            if ($group === '') {
                continue;
            }

            if (self::matchesAndGroup($normalizedInstalled, $group)) {
                return true;
            }
        }

        return false;
    }

    private static function matchesAndGroup(string $normalizedInstalled, string $andGroup): bool
    {
        $constraints = preg_split('/\s*,\s*/', $andGroup);
        if (!is_array($constraints) || $constraints === []) {
            return false;
        }

        $evaluatedAny = false;
        foreach ($constraints as $constraint) {
            $constraint = trim($constraint);
            if ($constraint === '') {
                continue;
            }

            if (!self::matchesSingleConstraint($normalizedInstalled, $constraint)) {
                return false;
            }

            $evaluatedAny = true;
        }

        return $evaluatedAny;
    }

    private static function matchesSingleConstraint(string $normalizedInstalled, string $constraint): bool
    {
        if ($constraint === '*') {
            return true;
        }

        if (preg_match('/^(>=|<=|!=|==|=|>|<)?\s*([^\s,]+)$/', $constraint, $matches) !== 1) {
            return false;
        }

        $operator = $matches[1] !== '' ? $matches[1] : '=';
        $targetRaw = $matches[2];
        $targetNormalized = self::normalize($targetRaw);
        if ($targetNormalized === null) {
            return false;
        }

        $cmp = version_compare($normalizedInstalled, $targetNormalized);

        return match ($operator) {
            '>=' => $cmp >= 0,
            '<=' => $cmp <= 0,
            '>' => $cmp > 0,
            '<' => $cmp < 0,
            '=', '==' => $cmp === 0,
            default => $cmp !== 0,
        };
    }
}
