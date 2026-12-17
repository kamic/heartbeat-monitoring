<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use App\Config\BootstrapConfig;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Schema\AbstractAsset;
use Doctrine\DBAL\Schema\NamedObject;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\ORMSetup;
use InvalidArgumentException;
use PDO;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;

/**
 * Erstellt die konfigurierte Doctrine-ORM-3-EntityManager-Instanz für MySQL/MariaDB und SQLite.
 *
 * Sicherheits- & Plattform-Merkmale:
 * - PHP 8.5 Native Lazy Objects (`enableNativeLazyObjects(true)` -> keine Proxy-Generierung nötig)
 * - Echte Prepared Statements (`PDO::ATTR_EMULATE_PREPARES => false`, ASVS V1.2.4)
 * - SQLite Foreign-Key-Durchsetzung (`PRAGMA foreign_keys = ON`) in automatisierten Tests
 * - Filtert die interne Migrationstabelle (`doctrine_migration_versions`) aus Schema-Diffs heraus
 */
final class EntityManagerFactory
{
    public const string MIGRATIONS_TABLE_NAME = 'doctrine_migration_versions';

    public static function create(BootstrapConfig $config): EntityManagerInterface
    {
        // Verhindert Zeitzonen-Versatz bei Hydration von MySQL `DATETIME` auf Hostern mit z. B. Europe/Vienna (B-006).
        date_default_timezone_set('UTC');

        $cache = $config->isProduction()
            ? new FilesystemAdapter(
                namespace: 'doctrine',
                defaultLifetime: 0,
                directory: $config->cachePath . '/doctrine',
            )
            : new ArrayAdapter();

        $ormConfig = ORMSetup::createAttributeMetadataConfig(
            paths: [$config->rootPath . '/src/Domain/Entity'],
            isDevMode: !$config->isProduction(),
            cache: $cache,
        );
        $ormConfig->enableNativeLazyObjects(true);

        // Interne Doctrine-Migrations-Tabelle beim Schema-Abgleich ausblenden.
        $ormConfig->setSchemaAssetsFilter(static function (string|AbstractAsset $asset): bool {
            if ($asset instanceof NamedObject) {
                $name = $asset->getObjectName()->toString();
            } elseif (is_string($asset)) {
                $name = $asset;
            } else {
                return true;
            }

            return $name !== self::MIGRATIONS_TABLE_NAME;
        });

        $connection = self::createConnection($config, $ormConfig);

        return new EntityManager($connection, $ormConfig);
    }

    private static function createConnection(
        BootstrapConfig $config,
        \Doctrine\ORM\Configuration $ormConfig,
    ): Connection {
        $db = $config->database;
        $driver = is_string($db['driver'] ?? null) ? $db['driver'] : 'pdo_mysql';

        if ($driver === 'pdo_sqlite') {
            $memory = ($db['memory'] ?? false) === true;
            $path = is_string($db['path'] ?? null) ? $db['path'] : null;

            if ($memory) {
                $connection = DriverManager::getConnection([
                    'driver' => 'pdo_sqlite',
                    'memory' => true,
                ], $ormConfig);
            } elseif ($path !== null && $path !== '') {
                $connection = DriverManager::getConnection([
                    'driver' => 'pdo_sqlite',
                    'path' => $path,
                ], $ormConfig);
            } else {
                throw new InvalidArgumentException('Für pdo_sqlite muss entweder memory=true oder path konfiguriert sein.');
            }

            // SQLite erzwingt Foreign-Key-Constraints nur bei explizitem PRAGMA.
            $connection->executeStatement('PRAGMA foreign_keys = ON');

            return $connection;
        }

        if ($driver === 'pdo_mysql') {
            $host = is_string($db['host'] ?? null) ? $db['host'] : '127.0.0.1';
            $port = is_int($db['port'] ?? null) ? $db['port'] : 3306;
            $dbname = is_string($db['dbname'] ?? null) ? $db['dbname'] : '';
            $user = is_string($db['user'] ?? null) ? $db['user'] : '';
            $password = is_string($db['password'] ?? null) ? $db['password'] : '';
            $charset = is_string($db['charset'] ?? null) ? $db['charset'] : 'utf8mb4';

            if ($dbname === '' || $user === '') {
                throw new InvalidArgumentException('MySQL-Konfiguration erfordert mindestens dbname und user.');
            }

            $driverOptions = [
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_STRINGIFY_FETCHES => false,
            ];

            $sslCa = is_string($db['ssl_ca'] ?? null) ? trim($db['ssl_ca']) : '';
            if ($sslCa !== '') {
                $driverOptions[\Pdo\Mysql::ATTR_SSL_CA] = $sslCa;
                $verifyServerCert = is_bool($db['ssl_verify_server_cert'] ?? null)
                    ? $db['ssl_verify_server_cert']
                    : true;
                $driverOptions[\Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT] = $verifyServerCert;
            }

            return DriverManager::getConnection([
                'driver' => 'pdo_mysql',
                'host' => $host,
                'port' => $port,
                'dbname' => $dbname,
                'user' => $user,
                'password' => $password,
                'charset' => $charset,
                'driverOptions' => $driverOptions,
            ], $ormConfig);
        }

        throw new InvalidArgumentException(sprintf('Nicht unterstützter Datenbanktreiber "%s".', $driver));
    }
}
