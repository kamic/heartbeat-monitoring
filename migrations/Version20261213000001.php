<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Ergänzt `devices.metric_display_config_json` für konfigurierbare Vorschau- und Übersichts-Metriken (E-013).
 *
 * Plattformunabhängig über das DBAL-Schema-API für MySQL/MariaDB und SQLite (In-Memory-Tests).
 */
final class Version20261213000001 extends AbstractMigration
{
    public function isTransactional(): bool
    {
        // MySQL/MariaDB führt bei DDL (ALTER TABLE) einen impliziten Commit aus;
        // transaktionale Migrationen würden sonst DBAL-Savepoints/Nesting-Level korrumpieren (B-003).
        return false;
    }

    public function getDescription(): string
    {
        return 'Ergänzt devices.metric_display_config_json für konfigurierbare Vorschau- und Übersichts-Metriken (E-013).';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->getTable('devices');
        if (!$table->hasColumn('metric_display_config_json')) {
            $table->addColumn('metric_display_config_json', Types::TEXT, ['notnull' => false]);
        }
    }

    public function down(Schema $schema): void
    {
        $table = $schema->getTable('devices');
        if ($table->hasColumn('metric_display_config_json')) {
            $table->dropColumn('metric_display_config_json');
        }
    }
}
