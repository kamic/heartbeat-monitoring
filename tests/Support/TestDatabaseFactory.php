<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Config\BootstrapConfig;
use App\Infrastructure\Persistence\EntityManagerFactory;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Wiederverwendbarer SQLite-In-Memory-Test-Bootstrap für alle Datenbank- und Integrationstests (T1.3+).
 */
final class TestDatabaseFactory
{
    public const string TEST_MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    public static function createTestConfig(bool $singleHostMode = false, bool $requireHttps = true): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => self::TEST_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => $singleHostMode,
                'require_https' => $requireHttps,
            ],
            'database' => [
                'driver' => 'pdo_sqlite',
                'memory' => true,
            ],
            'paths' => [
                'root' => dirname(__DIR__, 2),
            ],
        ]);
    }

    /**
     * Erstellt einen frischen SQLite-In-Memory-EntityManager inkl. aktivierter Foreign Keys
     * und optional automatisch ausgeführten Doctrine-Migrationen.
     */
    public static function createMigratedEntityManager(bool $runMigrations = true): EntityManagerInterface
    {
        $config = self::createTestConfig();
        $entityManager = EntityManagerFactory::create($config);

        if ($runMigrations) {
            MigrationRunnerFactory::migrate($entityManager, $config->rootPath . '/migrations', 'latest');
        }

        return $entityManager;
    }
}
