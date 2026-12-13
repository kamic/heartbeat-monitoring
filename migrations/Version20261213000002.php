<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Erstellt die Tabelle `cloud_backup_targets` für automatisierte Multi-Cloud-Backups (E-017).
 *
 * Plattformunabhängig über das DBAL-Schema-API für MySQL/MariaDB und SQLite (In-Memory-Tests).
 */
final class Version20261213000002 extends AbstractMigration
{
    public function isTransactional(): bool
    {
        // MySQL/MariaDB führt bei DDL (CREATE/DROP TABLE) einen impliziten Commit aus;
        // transaktionale Migrationen würden sonst DBAL-Savepoints/Nesting-Level korrumpieren (B-003).
        return false;
    }

    public function getDescription(): string
    {
        return 'Erstellt Tabelle cloud_backup_targets für automatisierte Multi-Cloud-Backups (E-017).';
    }

    public function up(Schema $schema): void
    {
        if ($schema->hasTable('cloud_backup_targets')) {
            return;
        }

        $table = $schema->createTable('cloud_backup_targets');
        $table->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $table->addColumn('name', Types::STRING, ['length' => 100]);
        $table->addColumn('provider', Types::STRING, ['length' => 24]);
        $table->addColumn('is_enabled', Types::BOOLEAN);
        $table->addColumn('config_enc', Types::TEXT);
        $table->addColumn('retention_count', Types::INTEGER);
        $table->addColumn('last_status', Types::STRING, ['length' => 16, 'notnull' => false]);
        $table->addColumn('last_run_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('last_backup_filename', Types::STRING, ['length' => 191, 'notnull' => false]);
        $table->addColumn('last_backup_bytes', Types::INTEGER, ['notnull' => false]);
        $table->addColumn('last_error', Types::STRING, ['length' => 500, 'notnull' => false]);
        $table->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $table->setPrimaryKey(['id']);
        $table->addIndex(['is_enabled'], 'idx_cloud_backup_targets_enabled');
    }

    public function down(Schema $schema): void
    {
        if ($schema->hasTable('cloud_backup_targets')) {
            $schema->dropTable('cloud_backup_targets');
        }
    }
}
