<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Application\Service\Setup\SetupService;
use App\Config\BootstrapConfig;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Persistence\EntityManagerFactory;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\ORM\EntityManagerInterface;
use JsonException;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Führt SFTP-autorisierte Einmal-Datenbankaufgaben über `POST /cron/deploy-db` aus (`E-006`).
 *
 * Sicherheitsmodell (OWASP ASVS 5.0.0 L2 – reines SFTP + HTTPS ohne SSH/phpMyAdmin):
 * - Fail-Closed / unsichtbar im Normalbetrieb: existiert `var/.deploy-task.json` nicht,
 *   antwortet der Endpunkt stets mit HTTP 404.
 * - Einmal-Verbrauch: die Task-Datei wird unmittelbar beim ersten Aufruf gelöscht (unabhängig
 *   davon, ob Token, Ablaufzeit oder Ausführung erfolgreich waren) – verhindert Replay & Bruteforce.
 * - Kryptografische Autorisierung: nur der SHA-256-Hash eines 256-Bit-CSPRNG-Tokens liegt in
 *   `var/.deploy-task.json`; Vergleich konstantzeitig via `hash_equals()`.
 * - Maximale TTL: Aufgaben dürfen maximal 10 Minuten in der Zukunft ablaufen.
 * - Reset-Schutz: `reset` ist standardmäßig nur zulässig, wenn `app_settings.setup.completed_at`
 *   NICHT gesetzt ist (unvollständiges/abgebrochenes Erst-Setup). Ein Voll-Reset einer laufenden
 *   Instanz erfordert explizites `force_reset: true` in der SFTP-Task-Datei.
 */
final readonly class DeployDatabaseService
{
    public const string TASK_RELATIVE_PATH = 'var/.deploy-task.json';
    private const int MAX_TTL_SECONDS = 600;
    private const int MAX_TASK_FILE_BYTES = 4096;

    /**
     * @var list<string>
     */
    private const array ALLOWED_ACTIONS = ['status', 'migrate', 'reset'];

    public function __construct(
        private BootstrapConfig $config,
        private EntityManagerInterface $entityManager,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        private ?string $taskFilePathOverride = null,
    ) {
    }

    public function getTaskFilePath(): string
    {
        if ($this->taskFilePathOverride !== null && $this->taskFilePathOverride !== '') {
            return $this->taskFilePathOverride;
        }

        return $this->config->rootPath . '/' . self::TASK_RELATIVE_PATH;
    }

    public function executeAuthorizedTask(
        string $authorizationHeader,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): DeployDatabaseTaskResult {
        $taskFile = $this->getTaskFilePath();
        if (!is_file($taskFile)) {
            return new DeployDatabaseTaskResult(404, [
                'ok' => false,
                'error' => 'Nicht gefunden.',
            ]);
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        // Task-Datei sofort einlesen und atomar verbrauchen (Einmal-Nutzung, kein Replay/Bruteforce).
        $rawContent = $this->consumeTaskFile($taskFile);
        if ($rawContent === null) {
            $this->logger->warning('deploy_db.task_read_failed', [
                'ip' => $ipAddress,
            ]);

            return new DeployDatabaseTaskResult(403, [
                'ok' => false,
                'error' => 'Ungültige oder abgelaufene Wartungsaufgabe.',
            ]);
        }

        $parsed = $this->parseAndValidateTask($rawContent, $utcNow);
        if ($parsed === null) {
            $this->logger->warning('deploy_db.task_invalid_or_expired', [
                'ip' => $ipAddress,
            ]);

            return new DeployDatabaseTaskResult(403, [
                'ok' => false,
                'error' => 'Ungültige oder abgelaufene Wartungsaufgabe.',
            ]);
        }

        $rawToken = $this->extractBearerToken($authorizationHeader);
        if ($rawToken === null) {
            $this->logger->warning('deploy_db.missing_or_malformed_token', [
                'ip' => $ipAddress,
                'action' => $parsed['action'],
            ]);

            return new DeployDatabaseTaskResult(403, [
                'ok' => false,
                'error' => 'Nicht autorisiert.',
            ]);
        }

        $presentedHash = hash('sha256', $rawToken);
        if (!hash_equals($parsed['token_hash'], $presentedHash)) {
            $this->logger->warning('deploy_db.invalid_token', [
                'ip' => $ipAddress,
                'action' => $parsed['action'],
            ]);

            return new DeployDatabaseTaskResult(403, [
                'ok' => false,
                'error' => 'Nicht autorisiert.',
            ]);
        }

        return match ($parsed['action']) {
            'status' => $this->runStatus($ipAddress, $utcNow),
            'migrate' => $this->runMigrate($ipAddress, $utcNow),
            'reset' => $this->runReset($parsed['force_reset'], $ipAddress, $utcNow),
        };
    }

    private function consumeTaskFile(string $taskFile): ?string
    {
        // Atomares Umbenennen beansprucht die Einmal-Task-Datei exklusiv und verhindert paralleles Replay (ASVS V2.3.3).
        $claimedFile = $taskFile . '.' . bin2hex(random_bytes(8)) . '.claimed';
        if (!@rename($taskFile, $claimedFile)) {
            return null;
        }

        $content = null;
        try {
            $size = filesize($claimedFile);
            if ($size !== false && $size > 0 && $size <= self::MAX_TASK_FILE_BYTES) {
                $read = file_get_contents($claimedFile);
                if (is_string($read) && $read !== '') {
                    $content = $read;
                }
            }
        } finally {
            if (is_file($claimedFile)) {
                unlink($claimedFile);
            }
        }

        return $content;
    }

    /**
     * @return array{action: 'status'|'migrate'|'reset', force_reset: bool, token_hash: string}|null
     */
    private function parseAndValidateTask(string $rawJson, DateTimeImmutable $utcNow): ?array
    {
        try {
            $decoded = json_decode($rawJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (!is_array($decoded)) {
            return null;
        }

        $action = $decoded['action'] ?? null;
        if (!is_string($action) || !in_array($action, self::ALLOWED_ACTIONS, true)) {
            return null;
        }

        $tokenHash = $decoded['token_hash'] ?? null;
        if (!is_string($tokenHash) || preg_match('/^[0-9a-f]{64}$/', $tokenHash) !== 1) {
            return null;
        }

        $expiresRaw = $decoded['expires_at_utc'] ?? null;
        if (!is_string($expiresRaw) || trim($expiresRaw) === '') {
            return null;
        }

        try {
            $expiresAt = (new DateTimeImmutable($expiresRaw))->setTimezone(new DateTimeZone('UTC'));
        } catch (Throwable) {
            return null;
        }

        $maxAllowedExpiry = $utcNow->modify('+' . self::MAX_TTL_SECONDS . ' seconds');
        if ($expiresAt < $utcNow || $expiresAt > $maxAllowedExpiry) {
            return null;
        }

        $forceReset = ($decoded['force_reset'] ?? false) === true;

        /** @var 'status'|'migrate'|'reset' $typedAction */
        $typedAction = $action;

        return [
            'action' => $typedAction,
            'force_reset' => $forceReset,
            'token_hash' => $tokenHash,
        ];
    }

    private function extractBearerToken(string $authorizationHeader): ?string
    {
        $trimmed = trim($authorizationHeader);
        if (preg_match('/^Bearer\s+([0-9a-fA-F]{64})$/', $trimmed, $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    private function runStatus(string $ipAddress, DateTimeImmutable $utcNow): DeployDatabaseTaskResult
    {
        $snapshot = $this->collectDatabaseSnapshot();

        $this->logger->info('deploy_db.status_checked', [
            'ip' => $ipAddress,
            'tables_count' => $snapshot['tables_count'],
            'pending_migrations_count' => count($snapshot['pending_migrations']),
            'setup_completed' => $snapshot['setup_completed'],
        ]);

        return new DeployDatabaseTaskResult(200, [
            'ok' => true,
            'action' => 'status',
            'checked_at_utc' => $utcNow->format('Y-m-d\TH:i:s\Z'),
            'tables_count' => $snapshot['tables_count'],
            'user_count' => $snapshot['user_count'],
            'setup_completed' => $snapshot['setup_completed'],
            'setup_completed_at' => $snapshot['setup_completed_at'],
            'available_migrations' => $snapshot['available_migrations'],
            'executed_migrations' => $snapshot['executed_migrations'],
            'pending_migrations' => $snapshot['pending_migrations'],
        ]);
    }

    private function runMigrate(string $ipAddress, DateTimeImmutable $utcNow): DeployDatabaseTaskResult
    {
        $before = $this->collectDatabaseSnapshot();

        MigrationRunnerFactory::migrate(
            $this->entityManager,
            $this->config->rootPath . '/migrations',
            'latest',
        );

        $after = $this->collectDatabaseSnapshot();
        $applied = array_values(array_diff($after['executed_migrations'], $before['executed_migrations']));

        $this->logger->info('deploy_db.migrate_completed', [
            'ip' => $ipAddress,
            'applied_count' => count($applied),
            'pending_after' => count($after['pending_migrations']),
        ]);

        $this->logAuditIfAvailable(
            eventType: 'deploy.db_migrate',
            severity: AuditSeverity::Info,
            ipAddress: $ipAddress,
            details: [
                'applied_migrations' => $applied,
                'executed_total' => count($after['executed_migrations']),
            ],
            occurredAt: $utcNow,
        );

        return new DeployDatabaseTaskResult(200, [
            'ok' => true,
            'action' => 'migrate',
            'executed_at_utc' => $utcNow->format('Y-m-d\TH:i:s\Z'),
            'applied_migrations' => $applied,
            'applied_count' => count($applied),
            'executed_migrations' => $after['executed_migrations'],
            'pending_migrations' => $after['pending_migrations'],
            'tables_count' => $after['tables_count'],
        ]);
    }

    private function runReset(
        bool $forceReset,
        string $ipAddress,
        DateTimeImmutable $utcNow,
    ): DeployDatabaseTaskResult {
        $snapshot = $this->collectDatabaseSnapshot();

        if ($snapshot['setup_completed'] && !$forceReset) {
            $this->logger->warning('deploy_db.reset_blocked_completed_setup', [
                'ip' => $ipAddress,
                'setup_completed_at' => $snapshot['setup_completed_at'],
                'user_count' => $snapshot['user_count'],
            ]);

            $this->logAuditIfAvailable(
                eventType: 'deploy.db_reset_blocked',
                severity: AuditSeverity::Warning,
                ipAddress: $ipAddress,
                details: ['reason' => 'setup_already_completed'],
                occurredAt: $utcNow,
            );

            return new DeployDatabaseTaskResult(409, [
                'ok' => false,
                'action' => 'reset',
                'error' => 'Reset abgelehnt: Das Erst-Setup ist bereits abgeschlossen. Für einen vollständigen Reset ist --force-reset-db erforderlich.',
            ]);
        }

        $connection = $this->entityManager->getConnection();
        $platform = $connection->getDatabasePlatform();
        $dbalConfig = $connection->getConfiguration();
        $previousFilter = $dbalConfig->getSchemaAssetsFilter();
        $dbalConfig->setSchemaAssetsFilter(static fn (): bool => true);

        $droppedTables = [];
        try {
            $schemaManager = $connection->createSchemaManager();
            $allTables = array_values(array_filter(
                $schemaManager->listTableNames(),
                static fn (string $table): bool => !str_starts_with($table, 'sqlite_'),
            ));
            sort($allTables);

            if ($allTables !== []) {
                if ($platform instanceof AbstractMySQLPlatform) {
                    $connection->executeStatement('SET FOREIGN_KEY_CHECKS = 0');
                } elseif ($platform instanceof SQLitePlatform) {
                    $connection->executeStatement('PRAGMA foreign_keys = OFF');
                }

                try {
                    foreach ($allTables as $tableName) {
                        $quoted = $platform->quoteSingleIdentifier($tableName);
                        $connection->executeStatement($platform->getDropTableSQL($quoted));
                        $droppedTables[] = $tableName;
                    }
                } finally {
                    if ($platform instanceof AbstractMySQLPlatform) {
                        $connection->executeStatement('SET FOREIGN_KEY_CHECKS = 1');
                    } elseif ($platform instanceof SQLitePlatform) {
                        $connection->executeStatement('PRAGMA foreign_keys = ON');
                    }
                }
            }
        } finally {
            $dbalConfig->setSchemaAssetsFilter($previousFilter);
        }

        $this->entityManager->clear();

        $this->logger->warning('deploy_db.reset_completed', [
            'ip' => $ipAddress,
            'force_reset' => $forceReset,
            'dropped_count' => count($droppedTables),
        ]);

        return new DeployDatabaseTaskResult(200, [
            'ok' => true,
            'action' => 'reset',
            'executed_at_utc' => $utcNow->format('Y-m-d\TH:i:s\Z'),
            'force_reset' => $forceReset,
            'dropped_tables' => $droppedTables,
            'dropped_count' => count($droppedTables),
        ]);
    }

    /**
     * @return array{
     *     tables_count: int,
     *     user_count: int,
     *     setup_completed: bool,
     *     setup_completed_at: ?string,
     *     available_migrations: list<string>,
     *     executed_migrations: list<string>,
     *     pending_migrations: list<string>,
     * }
     */
    private function collectDatabaseSnapshot(): array
    {
        $connection = $this->entityManager->getConnection();
        $dbalConfig = $connection->getConfiguration();
        $previousFilter = $dbalConfig->getSchemaAssetsFilter();
        $dbalConfig->setSchemaAssetsFilter(static fn (): bool => true);

        try {
            $schemaManager = $connection->createSchemaManager();
            $allTables = array_values(array_filter(
                $schemaManager->listTableNames(),
                static fn (string $table): bool => !str_starts_with($table, 'sqlite_'),
            ));

            $appTables = array_values(array_filter(
                $allTables,
                static fn (string $table): bool => $table !== EntityManagerFactory::MIGRATIONS_TABLE_NAME,
            ));

            $userCount = 0;
            if (in_array('users', $allTables, true)) {
                $userCount = (int) $connection->fetchOne('SELECT COUNT(*) FROM users');
            }

            $setupCompletedAt = null;
            if (in_array('app_settings', $allTables, true)) {
                $rawCompletedAt = $connection->fetchOne(
                    'SELECT setting_value FROM app_settings WHERE setting_key = :key',
                    ['key' => SetupService::KEY_SETUP_COMPLETED_AT],
                );
                if (is_string($rawCompletedAt) && trim($rawCompletedAt) !== '') {
                    $setupCompletedAt = trim($rawCompletedAt);
                }
            }

            $dependencyFactory = MigrationRunnerFactory::createDependencyFactory(
                $this->entityManager,
                $this->config->rootPath . '/migrations',
            );

            $availableMigrations = [];
            foreach ($dependencyFactory->getMigrationRepository()->getMigrations()->getItems() as $item) {
                $availableMigrations[] = (string) $item->getVersion();
            }
            sort($availableMigrations);

            $executedMigrations = [];
            if (in_array(EntityManagerFactory::MIGRATIONS_TABLE_NAME, $allTables, true)) {
                $rows = $connection->fetchFirstColumn(
                    'SELECT version FROM ' . EntityManagerFactory::MIGRATIONS_TABLE_NAME . ' ORDER BY version ASC',
                );
                foreach ($rows as $row) {
                    if (is_string($row) && $row !== '') {
                        $executedMigrations[] = $row;
                    }
                }
            }

            $pendingMigrations = array_values(array_diff($availableMigrations, $executedMigrations));

            return [
                'tables_count' => count($appTables),
                'user_count' => $userCount,
                'setup_completed' => $setupCompletedAt !== null,
                'setup_completed_at' => $setupCompletedAt,
                'available_migrations' => $availableMigrations,
                'executed_migrations' => $executedMigrations,
                'pending_migrations' => $pendingMigrations,
            ];
        } finally {
            $dbalConfig->setSchemaAssetsFilter($previousFilter);
        }
    }

    /**
     * @param array<string, mixed> $details
     */
    private function logAuditIfAvailable(
        string $eventType,
        AuditSeverity $severity,
        string $ipAddress,
        array $details,
        DateTimeImmutable $occurredAt,
    ): void {
        try {
            $schemaManager = $this->entityManager->getConnection()->createSchemaManager();
            if (!$schemaManager->tablesExist(['audit_logs'])) {
                return;
            }

            $this->auditLogger->log(
                eventType: $eventType,
                severity: $severity,
                actorUserId: null,
                ipAddress: $ipAddress !== '' ? $ipAddress : null,
                targetType: 'database',
                targetId: 'deploy_maintenance',
                details: $details,
                occurredAt: $occurredAt,
            );
        } catch (Throwable) {
            // Audit-Log-Ausfall darf Wartungsantwort nicht unkontrolliert abbrechen (ASVS V16.5.2).
        }
    }
}
