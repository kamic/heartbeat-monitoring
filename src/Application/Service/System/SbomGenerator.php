<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use JsonException;
use RuntimeException;

/**
 * Erzeugt eine deterministische CycloneDX-1.5-SBOM (`docs/sbom.cdx.json`) aus `composer.json` und `composer.lock`.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderung:
 * - V15.1.2: Vollständiges Komponenten-Inventar (SBOM) aller verwendeten Drittanbieter-Bibliotheken
 *   inkl. PURL, Lizenz, Quell-Repository und Abhängigkeitsgraph.
 */
final readonly class SbomGenerator
{
    public const string CYCLONEDX_SCHEMA = 'http://cyclonedx.org/schema/bom-1.5.schema.json';

    public const string CYCLONEDX_SPEC_VERSION = '1.5';

    /**
     * Erzeugt die strukturierte CycloneDX-1.5-SBOM als Array.
     *
     * @return array<string, mixed>
     */
    public function generateFromProjectRoot(string $projectRoot): array
    {
        $composerJsonPath = rtrim($projectRoot, '/\\') . '/composer.json';
        $composerLockPath = rtrim($projectRoot, '/\\') . '/composer.lock';

        $composerJson = $this->readJsonFile($composerJsonPath);
        $composerLock = $this->readJsonFile($composerLockPath);

        $rootName = is_string($composerJson['name'] ?? null) && $composerJson['name'] !== ''
            ? $composerJson['name']
            : 'kamic/heartbeat-monitoring';
        $rootDescription = is_string($composerJson['description'] ?? null)
            ? $composerJson['description']
            : '';
        $rootLicense = is_string($composerJson['license'] ?? null)
            ? $composerJson['license']
            : 'proprietary';

        $directRequire = is_array($composerJson['require'] ?? null) ? $composerJson['require'] : [];
        $directPackageNames = [];
        foreach (array_keys($directRequire) as $pkgName) {
            if (is_string($pkgName) && str_contains($pkgName, '/')) {
                $directPackageNames[strtolower($pkgName)] = true;
            }
        }

        $contentHash = is_string($composerLock['content-hash'] ?? null) && $composerLock['content-hash'] !== ''
            ? $composerLock['content-hash']
            : hash('sha256', (string) file_get_contents($composerLockPath));

        $rawPackages = is_array($composerLock['packages'] ?? null) ? $composerLock['packages'] : [];

        $components = [];
        $purlByName = [];
        $packageRequires = [];

        foreach ($rawPackages as $rawPackage) {
            if (!is_array($rawPackage)) {
                continue;
            }

            $name = is_string($rawPackage['name'] ?? null) ? $rawPackage['name'] : '';
            $version = is_string($rawPackage['version'] ?? null) ? $rawPackage['version'] : '';
            if ($name === '' || $version === '') {
                continue;
            }

            $normalizedName = strtolower($name);
            $purl = $this->buildComposerPurl($name, $version);
            $purlByName[$normalizedName] = $purl;

            [$group, $shortName] = $this->splitVendorAndName($name);
            $isDirect = isset($directPackageNames[$normalizedName]);

            $component = [
                'type' => 'library',
                'bom-ref' => $purl,
                'group' => $group,
                'name' => $shortName,
                'version' => $version,
                'scope' => 'required',
                'purl' => $purl,
            ];

            if (is_string($rawPackage['description'] ?? null) && $rawPackage['description'] !== '') {
                $component['description'] = $rawPackage['description'];
            }

            $licenses = $this->extractLicenses($rawPackage);
            if ($licenses !== []) {
                $component['licenses'] = $licenses;
            }

            $externalReferences = $this->extractExternalReferences($rawPackage);
            if ($externalReferences !== []) {
                $component['externalReferences'] = $externalReferences;
            }

            $properties = [
                [
                    'name' => 'composer:package-name',
                    'value' => $name,
                ],
                [
                    'name' => 'composer:dependency-type',
                    'value' => $isDirect ? 'direct' : 'transitive',
                ],
            ];

            $source = is_array($rawPackage['source'] ?? null) ? $rawPackage['source'] : [];
            if (is_string($source['reference'] ?? null) && $source['reference'] !== '') {
                $properties[] = [
                    'name' => 'composer:source-reference',
                    'value' => $source['reference'],
                ];
            }

            if (is_string($rawPackage['notification-url'] ?? null) && $rawPackage['notification-url'] !== '') {
                $properties[] = [
                    'name' => 'composer:repository',
                    'value' => $rawPackage['notification-url'],
                ];
            }

            $component['properties'] = $properties;
            $components[] = $component;

            $reqList = [];
            if (is_array($rawPackage['require'] ?? null)) {
                foreach (array_keys($rawPackage['require']) as $depName) {
                    if (is_string($depName) && str_contains($depName, '/')) {
                        $reqList[] = strtolower($depName);
                    }
                }
            }
            sort($reqList);
            $packageRequires[$normalizedName] = $reqList;
        }

        usort(
            $components,
            static fn (array $a, array $b): int => strcmp(
                $a['bom-ref'],
                $b['bom-ref'],
            ),
        );

        $rootBomRef = 'pkg:composer/' . $rootName;
        $directDependencyRefs = [];
        foreach (array_keys($directPackageNames) as $directName) {
            if (isset($purlByName[$directName])) {
                $directDependencyRefs[] = $purlByName[$directName];
            }
        }
        sort($directDependencyRefs);

        $dependencies = [
            [
                'ref' => $rootBomRef,
                'dependsOn' => $directDependencyRefs,
            ],
        ];

        $sortedNames = array_keys($purlByName);
        sort($sortedNames);
        foreach ($sortedNames as $pkgName) {
            $dependsOn = [];
            foreach ($packageRequires[$pkgName] ?? [] as $depName) {
                if (isset($purlByName[$depName])) {
                    $dependsOn[] = $purlByName[$depName];
                }
            }
            sort($dependsOn);
            $dependencies[] = [
                'ref' => $purlByName[$pkgName],
                'dependsOn' => $dependsOn,
            ];
        }

        [$rootGroup, $rootShortName] = $this->splitVendorAndName($rootName);
        $phpConstraint = is_string($directRequire['php'] ?? null) ? $directRequire['php'] : '^8.5';

        return [
            '$schema' => self::CYCLONEDX_SCHEMA,
            'bomFormat' => 'CycloneDX',
            'specVersion' => self::CYCLONEDX_SPEC_VERSION,
            'serialNumber' => $this->deriveDeterministicSerialNumber($contentHash),
            'version' => 1,
            'metadata' => [
                'component' => [
                    'type' => 'application',
                    'bom-ref' => $rootBomRef,
                    'group' => $rootGroup,
                    'name' => $rootShortName,
                    'description' => $rootDescription,
                    'licenses' => [
                        [
                            'license' => [
                                'name' => $rootLicense,
                            ],
                        ],
                    ],
                    'properties' => [
                        [
                            'name' => 'composer:php-requirement',
                            'value' => $phpConstraint,
                        ],
                        [
                            'name' => 'composer:lock-content-hash',
                            'value' => $contentHash,
                        ],
                    ],
                ],
                'tools' => [
                    'components' => [
                        [
                            'type' => 'application',
                            'name' => 'heartbeat-monitoring-sbom-generator',
                            'version' => '1.0.0',
                        ],
                    ],
                ],
            ],
            'components' => $components,
            'dependencies' => $dependencies,
        ];
    }

    /**
     * Erzeugt den formatierten JSON-String (deterministisch, mit abschließendem Newline).
     */
    public function generateJson(string $projectRoot): string
    {
        $bom = $this->generateFromProjectRoot($projectRoot);

        try {
            return json_encode(
                $bom,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
            ) . "\n";
        } catch (JsonException $e) {
            throw new RuntimeException('SBOM konnte nicht als JSON serialisiert werden: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Schreibt die CycloneDX-1.5-SBOM in eine Zieldatei.
     */
    public function writeToFile(string $projectRoot, string $outputPath): void
    {
        $directory = dirname($outputPath);
        if (!is_dir($directory) && !mkdir($directory, 0755, true) && !is_dir($directory)) {
            throw new RuntimeException('SBOM-Zielverzeichnis konnte nicht erstellt werden: ' . $directory);
        }

        $json = $this->generateJson($projectRoot);
        if (file_put_contents($outputPath, $json) === false) {
            throw new RuntimeException('SBOM-Datei konnte nicht geschrieben werden: ' . $outputPath);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function readJsonFile(string $path): array
    {
        if (!is_file($path)) {
            throw new RuntimeException('Benötigte Composer-Datei nicht gefunden: ' . $path);
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new RuntimeException('Composer-Datei konnte nicht gelesen werden: ' . $path);
        }

        try {
            $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('Ungültiges JSON in ' . $path . ': ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded)) {
            throw new RuntimeException('Unerwartete JSON-Struktur in ' . $path);
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    private function buildComposerPurl(string $name, string $version): string
    {
        $segments = array_map(
            static fn (string $part): string => rawurlencode($part),
            explode('/', $name, 2),
        );

        return 'pkg:composer/' . implode('/', $segments) . '@' . rawurlencode($version);
    }

    /**
     * @return array{0: string, 1: string}
     */
    private function splitVendorAndName(string $packageName): array
    {
        $parts = explode('/', $packageName, 2);
        if (count($parts) === 2) {
            return [$parts[0], $parts[1]];
        }

        return ['', $packageName];
    }

    /**
     * @param array<string, mixed> $rawPackage
     * @return list<array{license: array{id?: string, name?: string}}>
     */
    private function extractLicenses(array $rawPackage): array
    {
        $rawLicenses = $rawPackage['license'] ?? null;
        if (!is_array($rawLicenses)) {
            return [];
        }

        $result = [];
        foreach ($rawLicenses as $entry) {
            if (!is_string($entry) || trim($entry) === '') {
                continue;
            }
            $trimmed = trim($entry);
            if (preg_match('/^[A-Za-z0-9.+-]+$/', $trimmed) === 1) {
                $result[] = ['license' => ['id' => $trimmed]];
            } else {
                $result[] = ['license' => ['name' => $trimmed]];
            }
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $rawPackage
     * @return list<array{type: string, url: string}>
     */
    private function extractExternalReferences(array $rawPackage): array
    {
        $refs = [];

        $source = is_array($rawPackage['source'] ?? null) ? $rawPackage['source'] : [];
        if (is_string($source['url'] ?? null) && $source['url'] !== '') {
            $refs[] = [
                'type' => 'vcs',
                'url' => $source['url'],
            ];
        }

        $dist = is_array($rawPackage['dist'] ?? null) ? $rawPackage['dist'] : [];
        if (is_string($dist['url'] ?? null) && $dist['url'] !== '') {
            $refs[] = [
                'type' => 'distribution',
                'url' => $dist['url'],
            ];
        }

        if (is_string($rawPackage['homepage'] ?? null) && $rawPackage['homepage'] !== '') {
            $refs[] = [
                'type' => 'website',
                'url' => $rawPackage['homepage'],
            ];
        }

        return $refs;
    }

    private function deriveDeterministicSerialNumber(string $contentHash): string
    {
        $bytes = substr(hash('sha256', 'heartbeat-monitoring:sbom:' . $contentHash, true), 0, 16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x50);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        $hex = bin2hex($bytes);

        return sprintf(
            'urn:uuid:%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12),
        );
    }
}
