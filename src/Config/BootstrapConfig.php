<?php

declare(strict_types=1);

namespace App\Config;

use InvalidArgumentException;

/**
 * Unveränderliche Bootstrap-Konfiguration außerhalb der Datenbank.
 *
 * Enthält ausschließlich die minimal erforderlichen Startparameter
 * (DB-Verbindung, Master-Key, Host-Trennung und Basispfade). Alle fachlichen
 * Einstellungen werden in MySQL (`app_settings`) verwaltet.
 */
final readonly class BootstrapConfig
{
    /**
     * @param array<string, mixed> $database
     */
    public function __construct(
        public string $environment,
        public bool $debug,
        public string $appMasterKeyHex,
        public string $uiHost,
        public string $pingHost,
        public bool $singleHostMode,
        public bool $requireHttps,
        public array $database,
        public string $rootPath,
        public string $cachePath,
        public string $logsPath,
        public string $templatesPath,
    ) {
        if (!in_array($environment, ['production', 'development', 'test'], true)) {
            throw new InvalidArgumentException('Ungültige Umgebung konfiguriert.');
        }

        // OWASP ASVS 5.0.0 V13.4.2: Debug-Modus ist in Produktion strikt verboten.
        if ($environment === 'production' && $debug) {
            throw new InvalidArgumentException('Debug-Modus darf in Produktion nicht aktiviert sein.');
        }

        if (preg_match('/^[0-9a-fA-F]{64}$/', $appMasterKeyHex) !== 1) {
            throw new InvalidArgumentException('app_master_key muss exakt 64 Hex-Zeichen (32 Byte) enthalten.');
        }

        if ($uiHost === '' || $pingHost === '') {
            throw new InvalidArgumentException('UI-Host und Ping-Host müssen konfiguriert sein.');
        }

        // OWASP ASVS 5.0.0 V3.5.4: Im 2-Subdomain-Betrieb müssen UI- und Ping-Host zwingend getrennt sein.
        if (!$singleHostMode && $uiHost === $pingHost) {
            throw new InvalidArgumentException('Im 2-Subdomain-Betrieb müssen UI-Host und Ping-Host unterschiedlich sein.');
        }
    }

    /**
     * Erzeugt eine validierte Konfiguration aus einem PHP-Konfigurationsarray.
     *
     * @param array<string, mixed> $raw
     */
    public static function fromArray(array $raw): self
    {
        $environment = is_string($raw['environment'] ?? null) ? $raw['environment'] : 'production';
        $debug = ($raw['debug'] ?? false) === true;
        $masterKey = is_string($raw['app_master_key'] ?? null) ? $raw['app_master_key'] : '';

        $hosts = is_array($raw['hosts'] ?? null) ? $raw['hosts'] : [];
        $uiHost = is_string($hosts['ui_host'] ?? null) ? strtolower(trim($hosts['ui_host'])) : '';
        $pingHost = is_string($hosts['ping_host'] ?? null) ? strtolower(trim($hosts['ping_host'])) : '';
        $singleHostMode = ($hosts['single_host_mode'] ?? false) === true;
        $requireHttps = ($hosts['require_https'] ?? true) === true;

        $database = is_array($raw['database'] ?? null) ? $raw['database'] : [];
        /** @var array<string, mixed> $validatedDatabase */
        $validatedDatabase = [];
        foreach ($database as $key => $value) {
            if (is_string($key)) {
                $validatedDatabase[$key] = $value;
            }
        }

        $paths = is_array($raw['paths'] ?? null) ? $raw['paths'] : [];
        $defaultRoot = dirname(__DIR__, 2);
        $rootPath = is_string($paths['root'] ?? null) ? $paths['root'] : $defaultRoot;
        $cachePath = is_string($paths['cache'] ?? null) ? $paths['cache'] : $rootPath . '/var/cache';
        $logsPath = is_string($paths['logs'] ?? null) ? $paths['logs'] : $rootPath . '/var/log';
        $templatesPath = is_string($paths['templates'] ?? null) ? $paths['templates'] : $rootPath . '/templates';

        return new self(
            environment: $environment,
            debug: $debug,
            appMasterKeyHex: $masterKey,
            uiHost: $uiHost,
            pingHost: $pingHost,
            singleHostMode: $singleHostMode,
            requireHttps: $requireHttps,
            database: $validatedDatabase,
            rootPath: $rootPath,
            cachePath: $cachePath,
            logsPath: $logsPath,
            templatesPath: $templatesPath,
        );
    }

    /**
     * Gibt den binären 32-Byte-Master-Key für libsodium zurück.
     */
    public function getMasterKeyBytes(): string
    {
        $bytes = hex2bin($this->appMasterKeyHex);
        if ($bytes === false || strlen($bytes) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new InvalidArgumentException('Ungültiger binärer Master-Key.');
        }

        return $bytes;
    }

    public function isProduction(): bool
    {
        return $this->environment === 'production';
    }
}
