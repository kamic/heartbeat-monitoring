<?php

declare(strict_types=1);

/**
 * Bootstrap-Konfigurationsvorlage (AUSSERHALB des öffentlichen Webroots ablegen!).
 *
 * Kopiere diese Datei nach `config/bootstrap.php` (chmod 600) und befülle alle
 * Zugangsdaten. Alle weiteren Anwendungs-Einstellungen werden nach dem Erst-Setup
 * vollständig in der MySQL-Datenbank gespeichert.
 *
 * WICHTIG (OWASP ASVS 5.0.0 V13.3.1 / V13.4.2):
 * - `config/bootstrap.php` darf NIEMALS in Git eingecheckt werden (via .gitignore gesperrt).
 * - `debug` muss in Produktion zwingend `false` sein.
 * - `app_master_key` muss exakt 32 Byte (64 Hex-Zeichen) kryptografisch zufällig sein:
 *   php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
 */
return [
    // Umgebung: 'production' | 'development' | 'test'
    'environment' => 'production',

    // In Produktion IMMER false (OWASP ASVS V13.4.2)
    'debug' => false,

    // 32-Byte-Schlüssel als 64-stelliger Hex-String zur Verschlüsselung sensibler DB-Felder (libsodium)
    'app_master_key' => 'REPLACE_WITH_64_HEX_CHARS_FROM_RANDOM_BYTES_32',

    // Host-Trennung (ADR-03 / OWASP ASVS V3.5.4 & V4.1.2)
    // Im Produktionsbetrieb zwei getrennte Subdomains verwenden.
    // Für lokale Entwicklung darf `single_host_mode` auf `true` gesetzt werden.
    'hosts' => [
        'ui_host' => 'ops-example.deinedomain.at',
        'ping_host' => 'hb.deinedomain.at',
        'single_host_mode' => false,
        'require_https' => true,
    ],

    // MySQL/MariaDB-Verbindungsdaten (World4You Kundenbereich -> Webspace -> Datenbank)
    'database' => [
        'driver' => 'pdo_mysql',
        'host' => 'mysqlsvrXX.world4you.com',
        'port' => 3306,
        'dbname' => 'db_name',
        'user' => 'db_user',
        'password' => 'REPLACE_WITH_STRONG_DB_PASSWORD',
        'charset' => 'utf8mb4',
    ],

    // Verzeichnisse für Cache und interne Fehlerlogs (außerhalb public/)
    'paths' => [
        'root' => dirname(__DIR__),
        'cache' => dirname(__DIR__) . '/var/cache',
        'logs' => dirname(__DIR__) . '/var/log',
        'templates' => dirname(__DIR__) . '/templates',
    ],
];
