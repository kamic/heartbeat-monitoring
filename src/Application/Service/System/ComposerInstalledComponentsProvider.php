<?php

declare(strict_types=1);

namespace App\Application\Service\System;

/**
 * Liest `PHP_VERSION`, direkte Pakete aus `composer.json` sowie sämtliche installierten Pakete
 * (direkt & transitiv) aus `vendor/composer/installed.json` in reinem PHP ein (ADR-14, ASVS V15.2.1).
 */
final readonly class ComposerInstalledComponentsProvider implements InstalledComponentsProviderInterface
{
    private const string PACKAGE_NAME_PATTERN = '/^[a-z0-9](?:[_.-]?[a-z0-9]+)*\/[a-z0-9](?:[_.-]?[a-z0-9]+)*$/';

    public function __construct(
        private string $rootPath,
        private ?string $phpVersionOverride = null,
    ) {
    }

    public function collect(): InstalledComponentsSnapshot
    {
        $phpVersion = $this->phpVersionOverride ?? PHP_VERSION;
        $directPackageNames = $this->readDirectPackageNames();
        $installed = $this->readInstalledPackages($directPackageNames);

        return new InstalledComponentsSnapshot(
            phpVersion: $phpVersion,
            composerPackages: $installed,
        );
    }

    /**
     * @return array<string, true>
     */
    private function readDirectPackageNames(): array
    {
        $composerJsonPath = rtrim($this->rootPath, '/\\') . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($composerJsonPath) || !is_readable($composerJsonPath)) {
            return [];
        }

        $raw = file_get_contents($composerJsonPath);
        if (!is_string($raw) || $raw === '') {
            return [];
        }

        /** @var mixed $decoded */
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !isset($decoded['require']) || !is_array($decoded['require'])) {
            return [];
        }

        $direct = [];
        foreach (array_keys($decoded['require']) as $packageName) {
            if (!is_string($packageName)) {
                continue;
            }

            $normalized = strtolower(trim($packageName));
            if (preg_match(self::PACKAGE_NAME_PATTERN, $normalized) === 1) {
                $direct[$normalized] = true;
            }
        }

        return $direct;
    }

    /**
     * @param array<string, true> $directPackageNames
     *
     * @return list<InstalledComponent>
     */
    private function readInstalledPackages(array $directPackageNames): array
    {
        $installedPath = rtrim($this->rootPath, '/\\')
            . DIRECTORY_SEPARATOR . 'vendor'
            . DIRECTORY_SEPARATOR . 'composer'
            . DIRECTORY_SEPARATOR . 'installed.json';

        if (!is_file($installedPath) || !is_readable($installedPath)) {
            return [];
        }

        $raw = file_get_contents($installedPath);
        if (!is_string($raw) || $raw === '') {
            return [];
        }

        /** @var mixed $decoded */
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return [];
        }

        // Composer 2 speichert Pakete unter `packages`, Composer 1 direkt als Top-Level-Liste.
        $entries = isset($decoded['packages']) && is_array($decoded['packages'])
            ? $decoded['packages']
            : $decoded;

        $devPackageNames = [];
        if (isset($decoded['dev-package-names']) && is_array($decoded['dev-package-names'])) {
            foreach ($decoded['dev-package-names'] as $devName) {
                if (is_string($devName)) {
                    $devPackageNames[strtolower(trim($devName))] = true;
                }
            }
        }

        /** @var array<string, InstalledComponent> $byName */
        $byName = [];

        foreach ($entries as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            $nameRaw = $entry['name'] ?? null;
            $versionRaw = $entry['version_normalized'] ?? $entry['version'] ?? null;
            $prettyVersionRaw = $entry['version'] ?? null;

            if (!is_string($nameRaw) || !is_string($versionRaw)) {
                continue;
            }

            $name = strtolower(trim($nameRaw));
            if (preg_match(self::PACKAGE_NAME_PATTERN, $name) !== 1) {
                continue;
            }

            // Dev-only Pakete (phpunit, phpstan) nicht als Produktions-Komponenten melden.
            if (isset($devPackageNames[$name])) {
                continue;
            }

            $versionCandidate = is_string($prettyVersionRaw) && trim($prettyVersionRaw) !== ''
                ? trim($prettyVersionRaw)
                : trim($versionRaw);

            $normalizedVersion = SemverHelper::normalize($versionCandidate);
            if ($normalizedVersion === null) {
                continue;
            }

            $byName[$name] = new InstalledComponent(
                name: $name,
                version: $normalizedVersion,
                isDirect: isset($directPackageNames[$name]),
            );
        }

        ksort($byName);

        return array_values($byName);
    }
}
