<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use Doctrine\Migrations\Configuration\EntityManager\ExistingEntityManager;
use Doctrine\Migrations\Configuration\Migration\ConfigurationArray;
use Doctrine\Migrations\DependencyFactory;
use Doctrine\Migrations\MigratorConfiguration;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Konfiguriert Doctrine Migrations 3 für CLI-Kommandos, Setup-Assistenten und Tests.
 */
final class MigrationRunnerFactory
{
    public const string MIGRATIONS_NAMESPACE = 'App\\Migrations';

    public static function createDependencyFactory(
        EntityManagerInterface $entityManager,
        string $migrationsPath,
    ): DependencyFactory {
        $configLoader = new ConfigurationArray([
            'table_storage' => [
                'table_name' => EntityManagerFactory::MIGRATIONS_TABLE_NAME,
                'version_column_name' => 'version',
                'version_column_length' => 191,
                'executed_at_column_name' => 'executed_at',
                'execution_time_column_name' => 'execution_time',
            ],
            'migrations_paths' => [
                self::MIGRATIONS_NAMESPACE => $migrationsPath,
            ],
            'all_or_nothing' => false,
            'transactional' => false,
            'check_database_platform' => true,
            'organize_migrations' => 'none',
        ]);

        return DependencyFactory::fromEntityManager(
            $configLoader,
            new ExistingEntityManager($entityManager),
        );
    }

    /**
     * Führt alle ausstehenden Migrationen bis zur angegebenen Ziel-Version (`latest` oder `first`) aus.
     */
    public static function migrate(
        EntityManagerInterface $entityManager,
        string $migrationsPath,
        string $targetAlias = 'latest',
    ): void {
        $dbalConfig = $entityManager->getConnection()->getConfiguration();
        $previousFilter = $dbalConfig->getSchemaAssetsFilter();

        // Während Doctrine Migrations läuft, muss die Tabelle `doctrine_migration_versions`
        // für den SchemaManager sichtbar sein (sonst schlägt `ensureInitialized()` bei
        // wiederholten Läufen fehl).
        $dbalConfig->setSchemaAssetsFilter(static fn (): bool => true);

        try {
            $dependencyFactory = self::createDependencyFactory($entityManager, $migrationsPath);
            $dependencyFactory->getMetadataStorage()->ensureInitialized();

            $version = $dependencyFactory->getVersionAliasResolver()->resolveVersionAlias($targetAlias);
            $planCalculator = $dependencyFactory->getMigrationPlanCalculator();
            $plan = $planCalculator->getPlanUntilVersion($version);

            if (count($plan) === 0) {
                return;
            }

            $migratorConfig = (new MigratorConfiguration())
                ->setDryRun(false)
                ->setTimeAllQueries(false)
                ->setAllOrNothing(false);

            $dependencyFactory->getMigrator()->migrate($plan, $migratorConfig);
        } finally {
            $dbalConfig->setSchemaAssetsFilter($previousFilter);
        }
    }
}
