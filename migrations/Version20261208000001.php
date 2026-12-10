<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Ergänzt die 17. Tabelle `component_updates` für In-App-Update- & CVE-Erinnerungen (ADR-14, T5.6).
 *
 * Plattformunabhängig über das DBAL-Schema-API für MySQL/MariaDB und SQLite (In-Memory-Tests).
 */
final class Version20261208000001 extends AbstractMigration
{
    public function isTransactional(): bool
    {
        // MySQL/MariaDB führt bei DDL (CREATE/DROP TABLE) einen impliziten Commit aus;
        // transaktionale Migrationen würden sonst DBAL-Savepoints/Nesting-Level korrumpieren.
        return false;
    }

    public function getDescription(): string
    {
        return 'Erstellt Tabelle component_updates für PHP-/Composer-Update- und CVE-Erinnerungen (ADR-14).';
    }

    public function up(Schema $schema): void
    {
        $targetSchema = new Schema();

        $table = $targetSchema->createTable('component_updates');
        $table->addColumn('id', Types::INTEGER, ['autoincrement' => true]);
        $table->addColumn('component_type', Types::STRING, ['length' => 20]);
        $table->addColumn('component_name', Types::STRING, ['length' => 120]);
        $table->addColumn('installed_version', Types::STRING, ['length' => 64]);
        $table->addColumn('latest_version', Types::STRING, ['length' => 64]);
        $table->addColumn('update_type', Types::STRING, ['length' => 20]);
        $table->addColumn('advisory_id', Types::STRING, ['length' => 100, 'notnull' => false]);
        $table->addColumn('advisory_title', Types::STRING, ['length' => 255, 'notnull' => false]);
        $table->addColumn('advisory_url', Types::STRING, ['length' => 500, 'notnull' => false]);
        $table->addColumn('severity', Types::STRING, ['length' => 20]);
        $table->addColumn('first_detected_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('last_checked_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('last_notified_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('acknowledged_version', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('snoozed_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);

        $table->setPrimaryKey(['id']);
        $table->addUniqueIndex(
            ['component_type', 'component_name', 'update_type', 'advisory_id'],
            'uniq_component_updates_identity',
        );
        $table->addIndex(['update_type', 'severity'], 'idx_component_updates_type_severity');
        $table->addIndex(['last_checked_at'], 'idx_component_updates_last_checked');

        foreach ($targetSchema->toSql($this->platform) as $sql) {
            $this->addSql($sql);
        }
    }

    public function down(Schema $schema): void
    {
        $this->addSql($this->platform->getDropTableSQL('component_updates'));
    }
}
