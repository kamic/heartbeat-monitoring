<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use App\Application\Security\AuthorizationService;
use App\Application\Service\SettingsService;
use App\Application\Service\Setup\SetupAlreadyCompletedException;
use App\Application\Service\Setup\SetupService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\CloudBackupTarget;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\CloudBackupProvider;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\ORM\EntityManagerInterface;
use JsonException;
use Throwable;

/**
 * Pure-PHP-Restore-Service für verschlüsselte Komplett-Archive (`.hbbak`)
 * sowohl im Admin-Bereich als auch beim Host-Umzug im `/setup`-Assistenten (ADR-06 / T6.7).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V5.1.1 / V5.2.1: Striktes Upload-Größenlimit (50 MiB) und KDF-Ressourcen-Bounds gegen DoS
 * - V5.2.2: Dateiendungs-, Magic-Signatur- (`HBBAK1`), Format- & JSON-Schema-Validierung
 * - V5.2.3: Chunk-basierte Dekompression mit hartem 100-MiB-Limit gegen Gzip-/Zip-Bomben
 * - V5.3.2: Benutzer-Dateinamen werden niemals für Dateisystempfade verwendet
 * - V11.3.2 / V11.3.3: XChaCha20-Poly1305 AEAD-Prüfung inkl. Header-AAD vor jeder DB-Änderung (Fail-Closed)
 * - V11.4.4: Argon2id-Schlüsselableitung + Umschlüsselung aller DB-Secrets auf den Ziel-`APP_MASTER_KEY`
 * - V2.3.3: Vollständig atomare DB-Transaktion (bei Fehler bleibt der Bestand unangetastet)
 */
final readonly class RestoreService
{
    private const int INFLATE_CHUNK_BYTES = 65_536;

    public function __construct(
        private BootstrapConfig $config,
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private CryptoService $cryptoService,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Stellt ein verschlüsseltes Backup im angemeldeten Admin-Bereich wieder her.
     *
     * Alle Geheimnisse werden auf den aktuellen `APP_MASTER_KEY` dieses Hosts umgeschlüsselt.
     * Aktive Sessions und Rate-Limits werden bewusst geleert (saubere Neuanmeldung erforderlich).
     */
    public function restoreFromAdmin(
        User $actor,
        string $archiveBytes,
        string $originalFilename,
        string $backupPassword,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): RestoreResult {
        $this->authorizationService->assertAdmin($actor, 'backup.restore', $ipAddress);

        return $this->executeRestore(
            archiveBytes: $archiveBytes,
            originalFilename: $originalFilename,
            backupPassword: $backupPassword,
            targetMasterKeyBytes: $this->config->getMasterKeyBytes(),
            generatedMasterKeyHex: null,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            isSetupContext: false,
            now: $now,
        );
    }

    /**
     * Stellt ein verschlüsseltes Backup während des Erst-Setups auf einem frischen Host wieder her.
     *
     * - Sperrt sich mit `SetupAlreadyCompletedException`, sobald mindestens 1 Benutzer existiert.
     * - Führt bei komplett leerer Datenbank (nach kryptografischer Prüfung!) automatisch die
     *   Doctrine-Migrationen aus.
     * - Generiert bei `$generateNewMasterKey = true` einen neuen 256-Bit-`APP_MASTER_KEY` und
     *   schlüsselt alle DB-Secrets unmittelbar damit um (einmalige Rückgabe im `RestoreResult`).
     */
    public function restoreDuringSetup(
        string $archiveBytes,
        string $originalFilename,
        string $backupPassword,
        bool $generateNewMasterKey,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): RestoreResult {
        if ($this->isSetupAlreadyCompleted()) {
            throw new SetupAlreadyCompletedException('Das Erst-Setup wurde bereits abgeschlossen.');
        }

        $generatedMasterKeyHex = null;
        if ($generateNewMasterKey) {
            $targetMasterKeyBytes = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
            $generatedMasterKeyHex = bin2hex($targetMasterKeyBytes);
        } else {
            $targetMasterKeyBytes = $this->config->getMasterKeyBytes();
            if (hash_equals(str_repeat("\x00", 32), $targetMasterKeyBytes)) {
                throw new BackupValidationException([
                    'Der konfigurierte APP_MASTER_KEY darf kein Null-Platzhalter sein. Bitte neuen Schlüssel generieren oder config/bootstrap.php korrigieren.',
                ]);
            }
        }

        try {
            return $this->executeRestore(
                archiveBytes: $archiveBytes,
                originalFilename: $originalFilename,
                backupPassword: $backupPassword,
                targetMasterKeyBytes: $targetMasterKeyBytes,
                generatedMasterKeyHex: $generatedMasterKeyHex,
                actorUserId: null,
                ipAddress: $ipAddress,
                isSetupContext: true,
                now: $now,
            );
        } finally {
            sodium_memzero($targetMasterKeyBytes);
        }
    }

    private function executeRestore(
        string $archiveBytes,
        string $originalFilename,
        string $backupPassword,
        string $targetMasterKeyBytes,
        ?string $generatedMasterKeyHex,
        ?int $actorUserId,
        string $ipAddress,
        bool $isSetupContext,
        ?DateTimeImmutable $now,
    ): RestoreResult {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        // Phase 1: Vorab-Validierung (Dateiname, Größe, Passwort) ohne jede DB-Berührung
        $this->validateUploadBasics($archiveBytes, $originalFilename, $backupPassword);

        // Phase 2: Envelope prüfen, Argon2id-Key ableiten, AEAD-entschlüsseln & sicher dekomprimieren
        try {
            $decoded = $this->decryptAndParseArchive($archiveBytes, $backupPassword);
        } catch (BackupValidationException|BackupException $exception) {
            $this->logRestoreFailureSafe($actorUserId, $ipAddress, $isSetupContext, $exception->getMessage(), $utcNow);
            throw $exception;
        }

        // Phase 3: Struktur- & Schema-Validierung aller Tabellen und Pflicht-Admin-Prüfung
        try {
            $validatedTables = $this->validateDecodedTables($decoded['tables']);
        } catch (BackupValidationException|BackupException $exception) {
            $this->logRestoreFailureSafe($actorUserId, $ipAddress, $isSetupContext, $exception->getMessage(), $utcNow);
            throw $exception;
        }

        // Phase 4: Bei leerer DB (frischer Host im Setup) Schema anlegen
        $connection = $this->entityManager->getConnection();
        if ($isSetupContext) {
            $schemaManager = $connection->createSchemaManager();
            if (!$schemaManager->tablesExist(['users', 'app_settings', 'component_updates'])) {
                MigrationRunnerFactory::migrate($this->entityManager, $this->config->rootPath . '/migrations', 'latest');
            }
        }

        // Phase 5: Atomarer DB-Restore mit Umschlüsselung aller Geheimnisse auf den Ziel-Master-Key
        $targetCrypto = new CryptoService($targetMasterKeyBytes);
        $reEncryptedSettings = 0;
        $reEncryptedTotp = 0;
        $reEncryptedChannels = 0;
        $tableCounts = [];

        $connection->transactional(function (Connection $tx) use (
            $validatedTables,
            $targetCrypto,
            $isSetupContext,
            $utcNow,
            &$reEncryptedSettings,
            &$reEncryptedTotp,
            &$reEncryptedChannels,
            &$tableCounts,
        ): void {
            if ($isSetupContext) {
                $existingUsers = (int) $tx->fetchOne('SELECT COUNT(*) FROM users');
                if ($existingUsers > 0) {
                    throw new SetupAlreadyCompletedException('Das Erst-Setup wurde bereits abgeschlossen.');
                }
            }

            // Alle 17 Tabellen in FK-sicherer umgekehrter Reihenfolge leeren
            foreach (BackupSchemaDefinition::DELETE_ORDER as $table) {
                $tx->executeStatement('DELETE FROM ' . $tx->quoteIdentifier($table));
            }

            // Alle Tabellen in FK-sicherer Insert-Reihenfolge befüllen
            foreach (BackupSchemaDefinition::INSERT_ORDER as $table) {
                if (BackupSchemaDefinition::isEphemeralTable($table)) {
                    $tableCounts[$table] = 0;
                    continue;
                }

                $rows = $validatedTables[$table];
                $hasSetupCompletedKey = false;

                foreach ($rows as $row) {
                    $dbRow = $this->prepareRowForDatabase(
                        table: $table,
                        row: $row,
                        targetCrypto: $targetCrypto,
                        reEncryptedSettings: $reEncryptedSettings,
                        reEncryptedTotp: $reEncryptedTotp,
                        reEncryptedChannels: $reEncryptedChannels,
                    );

                    if ($table === 'app_settings' && ($dbRow['setting_key'] ?? null) === SetupService::KEY_SETUP_COMPLETED_AT) {
                        $hasSetupCompletedKey = true;
                    }

                    $this->insertRow($tx, $table, $dbRow);
                }

                if ($table === 'app_settings' && !$hasSetupCompletedKey) {
                    $this->insertRow($tx, 'app_settings', [
                        'setting_key' => SetupService::KEY_SETUP_COMPLETED_AT,
                        'setting_value' => $utcNow->format('Y-m-d\TH:i:s\Z'),
                        'is_encrypted' => false,
                        'updated_at' => $utcNow->format('Y-m-d H:i:s'),
                    ]);
                }

                $tableCounts[$table] = count($rows);
            }
        });

        // EntityManager- & Settings-Cache vollständig leeren, damit nachfolgende Aufrufe frische DB-Daten lesen
        $this->entityManager->clear();
        $this->settingsService->clearCache();

        $this->auditLogger->log(
            eventType: $isSetupContext ? 'setup.backup_restored' : 'backup.restored',
            severity: AuditSeverity::Warning,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'backup',
            targetId: $decoded['schema_version'],
            details: [
                'context' => $isSetupContext ? 'setup' : 'admin',
                'backup_created_at' => $decoded['created_at'],
                're_encrypted_settings' => $reEncryptedSettings,
                're_encrypted_totp' => $reEncryptedTotp,
                're_encrypted_channels' => $reEncryptedChannels,
                'generated_new_master_key' => $generatedMasterKeyHex !== null,
                'table_counts' => $tableCounts,
            ],
            occurredAt: $utcNow,
        );

        return new RestoreResult(
            schemaVersion: $decoded['schema_version'],
            backupCreatedAt: $decoded['created_at'],
            tableCounts: $tableCounts,
            reEncryptedSettingsCount: $reEncryptedSettings,
            reEncryptedTotpCount: $reEncryptedTotp,
            reEncryptedChannelsCount: $reEncryptedChannels,
            generatedMasterKeyHex: $generatedMasterKeyHex,
            restoredUserCount: $tableCounts['users'] ?? 0,
            restoredLocationCount: $tableCounts['locations'] ?? 0,
            restoredDeviceCount: $tableCounts['devices'] ?? 0,
        );
    }

    private function validateUploadBasics(string $archiveBytes, string $originalFilename, string $backupPassword): void
    {
        $errors = [];

        if (!BackupSchemaDefinition::hasValidBackupExtension($originalFilename)) {
            $errors[] = sprintf(
                'Ungültige Dateiendung. Es werden ausschließlich verschlüsselte %s-Archive akzeptiert.',
                BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
            );
        }

        $size = strlen($archiveBytes);
        if ($size === 0) {
            $errors[] = 'Bitte eine gültige Backup-Datei auswählen (Datei ist leer).';
        } elseif ($size > BackupSchemaDefinition::MAX_UPLOAD_BYTES) {
            $errors[] = 'Die hochgeladene Backup-Datei überschreitet das maximale Limit von 50 MiB.';
        }

        if ($backupPassword === '' || str_contains($backupPassword, "\x00")) {
            $errors[] = 'Bitte das gültige Backup-Passwort angeben.';
        } elseif (mb_strlen($backupPassword, 'UTF-8') > BackupSchemaDefinition::MAX_PASSWORD_LENGTH) {
            $errors[] = sprintf(
                'Das Backup-Passwort darf maximal %d Zeichen lang sein.',
                BackupSchemaDefinition::MAX_PASSWORD_LENGTH,
            );
        }

        if ($errors !== []) {
            throw new BackupValidationException($errors);
        }
    }

    /**
     * @return array{schema_version: string, created_at: string, tables: array<string, mixed>}
     */
    private function decryptAndParseArchive(string $archiveBytes, string $backupPassword): array
    {
        try {
            /** @var mixed $envelope */
            $envelope = json_decode($archiveBytes, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new BackupValidationException([
                'Die Datei ist kein gültiges Heartbeat-Backup-Archiv (ungültige Dateistruktur).',
            ]);
        }

        if (!is_array($envelope)) {
            throw new BackupValidationException(['Die Datei ist kein gültiges Heartbeat-Backup-Archiv.']);
        }

        // Strikte Magic- & Format-Signaturprüfung (ASVS V5.2.2)
        $magic = $envelope['magic'] ?? null;
        $formatVersion = $envelope['format_version'] ?? null;
        $appId = $envelope['app'] ?? null;
        $schemaVersion = $envelope['schema_version'] ?? null;
        $createdAt = $envelope['created_at'] ?? null;
        $kdf = $envelope['kdf'] ?? null;
        $cipher = $envelope['cipher'] ?? null;
        $uncompressedBytes = $envelope['uncompressed_bytes'] ?? null;
        $payload = $envelope['payload'] ?? null;

        if (
            $magic !== BackupSchemaDefinition::MAGIC
            || $formatVersion !== BackupSchemaDefinition::FORMAT_VERSION
            || $appId !== BackupSchemaDefinition::APP_IDENTIFIER
            || !is_string($schemaVersion)
            || !is_string($createdAt)
            || !is_array($kdf)
            || !is_array($cipher)
            || !is_int($uncompressedBytes)
            || !is_string($payload)
            || !str_starts_with($payload, CryptoService::VERSION_PREFIX)
        ) {
            throw new BackupValidationException([
                'Ungültige Backup-Signatur oder nicht unterstützte Formatversion.',
            ]);
        }

        if (!in_array($schemaVersion, BackupSchemaDefinition::SUPPORTED_SCHEMA_VERSIONS, true)) {
            throw new BackupValidationException([
                sprintf(
                    'Nicht unterstützte Schema-Version "%s" (erwartet: %s).',
                    $schemaVersion,
                    BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
                ),
            ]);
        }

        if ($uncompressedBytes < 2 || $uncompressedBytes > BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES) {
            throw new BackupValidationException([
                'Die deklarierte unkomprimierte Backup-Größe überschreitet das Sicherheitslimit von 100 MiB.',
            ]);
        }

        // KDF-Parameter gegen DoS und zu schwache Ableitung absichern (ASVS V5.2.1 / V11.4.4)
        $kdfAlgo = $kdf['algorithm'] ?? null;
        $saltEncoded = $kdf['salt'] ?? null;
        $opsLimit = $kdf['opslimit'] ?? null;
        $memLimit = $kdf['memlimit'] ?? null;

        if (
            $kdfAlgo !== BackupSchemaDefinition::KDF_ALGORITHM
            || !is_string($saltEncoded)
            || !is_int($opsLimit)
            || !is_int($memLimit)
            || $opsLimit < BackupSchemaDefinition::MIN_KDF_OPSLIMIT
            || $opsLimit > BackupSchemaDefinition::MAX_KDF_OPSLIMIT
            || $memLimit < BackupSchemaDefinition::MIN_KDF_MEMLIMIT
            || $memLimit > BackupSchemaDefinition::MAX_KDF_MEMLIMIT
        ) {
            throw new BackupValidationException([
                'Ungültige oder unsichere Schlüsselableitungsparameter (KDF) im Backup-Header.',
            ]);
        }

        $salt = $this->base64UrlDecode($saltEncoded);
        if ($salt === null || strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            throw new BackupValidationException(['Ungültiger Salt-Wert im Backup-Header.']);
        }

        $cipherAlgo = $cipher['algorithm'] ?? null;
        $compression = $cipher['compression'] ?? null;
        if (
            $cipherAlgo !== BackupSchemaDefinition::CIPHER_ALGORITHM
            || !is_string($compression)
            || !in_array($compression, ['gzip', 'none'], true)
        ) {
            throw new BackupValidationException(['Nicht unterstützter Verschlüsselungs- oder Kompressionsmodus.']);
        }

        /** @var array<string, mixed> $kdfMeta */
        $kdfMeta = [
            'algorithm' => $kdfAlgo,
            'salt' => $saltEncoded,
            'opslimit' => $opsLimit,
            'memlimit' => $memLimit,
        ];
        /** @var array<string, mixed> $cipherMeta */
        $cipherMeta = [
            'algorithm' => $cipherAlgo,
            'compression' => $compression,
        ];

        $aad = BackupSchemaDefinition::buildEnvelopeAad(
            magic: $magic,
            formatVersion: $formatVersion,
            appIdentifier: $appId,
            schemaVersion: $schemaVersion,
            createdAt: $createdAt,
            kdfMeta: $kdfMeta,
            cipherMeta: $cipherMeta,
            uncompressedBytes: $uncompressedBytes,
        );

        try {
            $derivedKey = $this->cryptoService->deriveKeyFromPassword($backupPassword, $salt, $opsLimit, $memLimit);
        } catch (CryptoException) {
            throw new BackupValidationException(['Schlüsselableitung für das Backup fehlgeschlagen.']);
        }

        try {
            $decryptedBytes = $this->cryptoService->decryptWithKey($payload, $derivedKey, $aad);
        } catch (CryptoException) {
            throw new BackupValidationException([
                'Archiv konnte nicht entschlüsselt werden: Falsches Backup-Passwort oder manipulierte/beschädigte Datei.',
            ]);
        } finally {
            sodium_memzero($derivedKey);
        }

        try {
            if ($compression === 'gzip') {
                $innerJson = $this->safeGzipDecompress($decryptedBytes, BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES);
            } else {
                if (strlen($decryptedBytes) > BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES) {
                    throw new BackupValidationException([
                        'Die entpackten Backup-Daten überschreiten das Sicherheitslimit von 100 MiB.',
                    ]);
                }
                $innerJson = $decryptedBytes;
            }

            if (strlen($innerJson) !== $uncompressedBytes) {
                throw new BackupValidationException([
                    'Integritätsprüfung fehlgeschlagen: Entpackte Größe stimmt nicht mit dem Header überein.',
                ]);
            }

            try {
                /** @var mixed $innerDocument */
                $innerDocument = json_decode($innerJson, true, 32, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                throw new BackupValidationException(['Der entschlüsselte Backup-Inhalt ist kein gültiges JSON.']);
            }
        } finally {
            sodium_memzero($decryptedBytes);
            if (isset($innerJson)) {
                sodium_memzero($innerJson);
            }
        }

        if (!is_array($innerDocument)) {
            throw new BackupValidationException(['Ungültige Struktur im entschlüsselten Backup-Inhalt.']);
        }

        $innerSchema = $innerDocument['schema_version'] ?? null;
        $tables = $innerDocument['tables'] ?? null;
        if (!is_string($innerSchema) || $innerSchema !== $schemaVersion || !is_array($tables)) {
            throw new BackupValidationException(['Schema-Version oder Tabellenstruktur im Backup ist inkonsistent.']);
        }

        /** @var array<string, mixed> $tablesMap */
        $tablesMap = [];
        foreach ($tables as $tableName => $tableRows) {
            if (!is_string($tableName)) {
                throw new BackupValidationException(['Ungültiger Tabellenname im Backup-Archiv.']);
            }
            $tablesMap[$tableName] = $tableRows;
        }

        return [
            'schema_version' => $schemaVersion,
            'created_at' => $createdAt,
            'tables' => $tablesMap,
        ];
    }

    /**
     * Dekomprimiert GZIP-Daten inkrementell in 64-KiB-Chunks und bricht sofort ab,
     * sobald `$maxBytes` überschritten wird (Schutz vor Zip-/Gzip-Bomben, ASVS V5.2.3).
     */
    private function safeGzipDecompress(string $compressed, int $maxBytes): string
    {
        if (!function_exists('inflate_init') || !function_exists('inflate_add')) {
            throw new BackupException('Die PHP-Erweiterung zlib wird zum Entpacken komprimierter Backups benötigt.');
        }

        $context = inflate_init(ZLIB_ENCODING_GZIP);
        if ($context === false) {
            throw new BackupException('GZIP-Dekompression konnte nicht initialisiert werden.');
        }

        $result = '';
        $totalOut = 0;
        $length = strlen($compressed);

        for ($offset = 0; $offset < $length; $offset += self::INFLATE_CHUNK_BYTES) {
            $chunk = substr($compressed, $offset, self::INFLATE_CHUNK_BYTES);
            $isLast = ($offset + self::INFLATE_CHUNK_BYTES) >= $length;
            $inflated = @inflate_add($context, $chunk, $isLast ? ZLIB_FINISH : ZLIB_NO_FLUSH);

            if (!is_string($inflated)) {
                throw new BackupValidationException([
                    'Das komprimierte Backup-Archiv ist beschädigt und konnte nicht entpackt werden.',
                ]);
            }

            $totalOut += strlen($inflated);
            if ($totalOut > $maxBytes) {
                throw new BackupValidationException([
                    'Die entpackten Backup-Daten überschreiten das Sicherheitslimit von 100 MiB (Dekompressionsschutz).',
                ]);
            }

            $result .= $inflated;
        }

        return $result;
    }

    /**
     * Validiert alle Tabellen & Zeilen strikt gegen die 17-Tabellen-Allowlist.
     *
     * @param array<string, mixed> $rawTables
     *
     * @return array<string, list<array<string, mixed>>>
     */
    private function validateDecodedTables(array $rawTables): array
    {
        foreach (array_keys($rawTables) as $tableName) {
            if (!BackupSchemaDefinition::isAllowedTable($tableName)) {
                throw new BackupValidationException([
                    sprintf('Unbekannte oder nicht zulässige Tabelle "%s" im Backup-Archiv.', $tableName),
                ]);
            }
        }

        $validated = [];
        $activeAdminCount = 0;

        foreach (BackupSchemaDefinition::INSERT_ORDER as $table) {
            if (BackupSchemaDefinition::isEphemeralTable($table)) {
                $validated[$table] = [];
                continue;
            }

            $rows = $rawTables[$table] ?? [];
            if (!is_array($rows)) {
                throw new BackupValidationException([
                    sprintf('Tabellendaten für "%s" sind ungültig.', $table),
                ]);
            }

            $normalizedRows = [];
            $columns = BackupSchemaDefinition::getTableColumns($table);

            foreach ($rows as $rowIndex => $row) {
                if (!is_array($row)) {
                    throw new BackupValidationException([
                        sprintf('Ungültige Zeile #%d in Tabelle "%s".', (int) $rowIndex, $table),
                    ]);
                }

                $normalizedRow = [];
                foreach ($columns as $colName => $colMeta) {
                    // Spezialfelder für entschlüsselte Secrets im portablen Format
                    if ($table === 'users' && $colName === 'totp_secret_enc') {
                        $plain = $row['totp_secret_plain'] ?? null;
                        if ($plain !== null && !is_string($plain)) {
                            throw new BackupValidationException(['Ungültiges TOTP-Secret-Format in Tabelle "users".']);
                        }
                        $normalizedRow['totp_secret_plain'] = $plain;
                        continue;
                    }

                    if ($table === 'notification_channels' && $colName === 'config_enc') {
                        $plainConfig = $row['config_plain'] ?? null;
                        if (!is_string($plainConfig) || $plainConfig === '') {
                            throw new BackupValidationException(['Fehlende Kanal-Konfiguration in Tabelle "notification_channels".']);
                        }
                        try {
                            $parsedConfig = json_decode($plainConfig, true, 16, JSON_THROW_ON_ERROR);
                        } catch (JsonException) {
                            throw new BackupValidationException(['Ungültiges JSON in einer Alarmkanal-Konfiguration.']);
                        }
                        if (!is_array($parsedConfig)) {
                            throw new BackupValidationException(['Alarmkanal-Konfiguration muss ein JSON-Objekt sein.']);
                        }
                        $normalizedRow['config_plain'] = $plainConfig;
                        continue;
                    }

                    if ($table === 'cloud_backup_targets' && $colName === 'config_enc') {
                        $plainConfig = $row['config_plain'] ?? null;
                        if (!is_string($plainConfig) || $plainConfig === '') {
                            throw new BackupValidationException(['Fehlende Ziel-Konfiguration in Tabelle "cloud_backup_targets".']);
                        }
                        try {
                            $parsedConfig = json_decode($plainConfig, true, 16, JSON_THROW_ON_ERROR);
                        } catch (JsonException) {
                            throw new BackupValidationException(['Ungültiges JSON in einer Cloud-Backup-Konfiguration.']);
                        }
                        if (!is_array($parsedConfig)) {
                            throw new BackupValidationException(['Cloud-Backup-Konfiguration muss ein JSON-Objekt sein.']);
                        }
                        $normalizedRow['config_plain'] = $plainConfig;
                        continue;
                    }

                    if (!array_key_exists($colName, $row)) {
                        if ($colMeta['nullable']) {
                            $normalizedRow[$colName] = null;
                            continue;
                        }
                        throw new BackupValidationException([
                            sprintf('Pflichtspalte "%s.%s" fehlt im Backup-Archiv.', $table, $colName),
                        ]);
                    }

                    $normalizedRow[$colName] = $this->validateColumnValue(
                        $table,
                        $colName,
                        $row[$colName],
                        $colMeta['type'],
                        $colMeta['nullable'],
                    );
                }

                if ($table === 'users') {
                    $roleRaw = is_string($normalizedRow['role'] ?? null) ? $normalizedRow['role'] : '';
                    if (UserRole::tryFrom($roleRaw) === null) {
                        throw new BackupValidationException(['Ungültige Benutzerrolle im Backup-Archiv.']);
                    }
                    if ($roleRaw === UserRole::Admin->value && ($normalizedRow['is_active'] ?? false) === true) {
                        $activeAdminCount++;
                    }
                } elseif ($table === 'notification_channels') {
                    $typeRaw = is_string($normalizedRow['type'] ?? null) ? $normalizedRow['type'] : '';
                    if (NotificationChannelType::tryFrom($typeRaw) === null) {
                        throw new BackupValidationException(['Ungültiger Alarmkanaltyp im Backup-Archiv.']);
                    }
                } elseif ($table === 'cloud_backup_targets') {
                    $providerRaw = is_string($normalizedRow['provider'] ?? null) ? $normalizedRow['provider'] : '';
                    if (CloudBackupProvider::tryFrom($providerRaw) === null) {
                        throw new BackupValidationException(['Ungültiger Cloud-Backup-Provider im Backup-Archiv.']);
                    }
                } elseif ($table === 'cron_locks') {
                    $normalizedRow['locked_until'] = null;
                }

                $normalizedRows[] = $normalizedRow;
            }

            $validated[$table] = $normalizedRows;
        }

        if ($activeAdminCount < 1) {
            throw new BackupValidationException([
                'Das Backup enthält kein aktives Administratorkonto und wird zum Schutz vor Aussperrung abgelehnt.',
            ]);
        }

        return $validated;
    }

    private function validateColumnValue(
        string $table,
        string $column,
        mixed $value,
        string $type,
        bool $nullable,
    ): int|float|bool|string|null {
        if ($value === null) {
            if ($nullable) {
                return null;
            }
            throw new BackupValidationException([
                sprintf('Spalte "%s.%s" darf nicht leer (NULL) sein.', $table, $column),
            ]);
        }

        return match ($type) {
            BackupSchemaDefinition::COL_INT => $this->castInt($table, $column, $value),
            BackupSchemaDefinition::COL_FLOAT => $this->castFloat($table, $column, $value),
            BackupSchemaDefinition::COL_BOOL => $this->castBool($table, $column, $value),
            BackupSchemaDefinition::COL_STRING,
            BackupSchemaDefinition::COL_DATETIME => $this->castString($table, $column, $value),
            default => throw new BackupException('Unbekannter Spaltentyp: ' . $type),
        };
    }

    private function castInt(string $table, string $column, mixed $value): int
    {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && preg_match('/^-?\d+$/', $value) === 1) {
            return (int) $value;
        }

        throw new BackupValidationException([sprintf('Ungültiger Ganzzahlwert in "%s.%s".', $table, $column)]);
    }

    private function castFloat(string $table, string $column, mixed $value): float
    {
        if (is_float($value) || is_int($value)) {
            return (float) $value;
        }
        if (is_string($value) && is_numeric($value)) {
            return (float) $value;
        }

        throw new BackupValidationException([sprintf('Ungültiger Zahlenwert in "%s.%s".', $table, $column)]);
    }

    private function castBool(string $table, string $column, mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if ($value === 0 || $value === 1 || $value === '0' || $value === '1') {
            return (int) $value === 1;
        }

        throw new BackupValidationException([sprintf('Ungültiger Wahrheitswert in "%s.%s".', $table, $column)]);
    }

    private function castString(string $table, string $column, mixed $value): string
    {
        if (is_string($value)) {
            return $value;
        }

        throw new BackupValidationException([sprintf('Ungültiger Textwert in "%s.%s".', $table, $column)]);
    }

    /**
     * Wandelt eine validierte Backup-Zeile in die Ziel-DB-Zeile um und verschlüsselt
     * alle Secrets mit dem Ziel-`APP_MASTER_KEY` neu (ASVS V11.2.2 / V11.3.2).
     *
     * @param array<string, mixed> $row
     *
     * @return array<string, int|float|bool|string|null>
     */
    private function prepareRowForDatabase(
        string $table,
        array $row,
        CryptoService $targetCrypto,
        int &$reEncryptedSettings,
        int &$reEncryptedTotp,
        int &$reEncryptedChannels,
    ): array {
        /** @var array<string, int|float|bool|string|null> $dbRow */
        $dbRow = [];
        $columns = BackupSchemaDefinition::getTableColumns($table);

        foreach (array_keys($columns) as $colName) {
            if ($table === 'users' && $colName === 'totp_secret_enc') {
                $plainSecret = $row['totp_secret_plain'] ?? null;
                if (is_string($plainSecret) && $plainSecret !== '') {
                    $userId = is_int($row['id'] ?? null) ? $row['id'] : 0;
                    $dbRow['totp_secret_enc'] = $targetCrypto->encrypt(
                        $plainSecret,
                        'users:totp:' . (string) $userId,
                    );
                    $reEncryptedTotp++;
                } else {
                    $dbRow['totp_secret_enc'] = null;
                }
                continue;
            }

            if ($table === 'notification_channels' && $colName === 'config_enc') {
                $plainConfig = is_string($row['config_plain'] ?? null) ? $row['config_plain'] : '{}';
                $userId = is_int($row['user_id'] ?? null) ? $row['user_id'] : 0;
                $typeRaw = is_string($row['type'] ?? null) ? $row['type'] : '';
                $aad = sprintf('notification_channels:user:%d:type:%s', $userId, $typeRaw);
                $dbRow['config_enc'] = $targetCrypto->encrypt($plainConfig, $aad);
                $reEncryptedChannels++;
                continue;
            }

            if ($table === 'cloud_backup_targets' && $colName === 'config_enc') {
                $plainConfig = is_string($row['config_plain'] ?? null) ? $row['config_plain'] : '{}';
                $providerRaw = is_string($row['provider'] ?? null) ? $row['provider'] : '';
                $provider = CloudBackupProvider::from($providerRaw);
                $dbRow['config_enc'] = $targetCrypto->encrypt($plainConfig, CloudBackupTarget::buildConfigAad($provider));
                $reEncryptedChannels++;
                continue;
            }

            $val = $row[$colName] ?? null;
            if ($table === 'app_settings' && $colName === 'setting_value') {
                $isEncrypted = ($row['is_encrypted'] ?? false) === true;
                $key = is_string($row['setting_key'] ?? null) ? $row['setting_key'] : '';
                if ($isEncrypted && is_string($val) && $val !== '') {
                    $dbRow['setting_value'] = $targetCrypto->encrypt($val, 'app_settings:' . $key);
                    $reEncryptedSettings++;
                    continue;
                }
            }

            if (is_int($val) || is_float($val) || is_bool($val) || is_string($val) || $val === null) {
                $dbRow[$colName] = $val;
            } else {
                $dbRow[$colName] = null;
            }
        }

        return $dbRow;
    }

    /**
     * Fügt eine Zeile strikt über parametrisierte Prepared Statements ein (ASVS V1.2.4).
     *
     * @param array<string, int|float|bool|string|null> $dbRow
     */
    private function insertRow(Connection $connection, string $table, array $dbRow): void
    {
        $columns = BackupSchemaDefinition::getTableColumns($table);
        $quotedTable = $connection->quoteIdentifier($table);

        $quotedCols = [];
        $placeholders = [];
        $params = [];
        $types = [];

        foreach ($columns as $colName => $colMeta) {
            $quotedCols[] = $connection->quoteIdentifier($colName);
            $placeholders[] = '?';
            $value = $dbRow[$colName] ?? null;

            if ($value === null) {
                $params[] = null;
                $types[] = ParameterType::NULL;
            } elseif ($colMeta['type'] === BackupSchemaDefinition::COL_BOOL) {
                $params[] = $value === true ? 1 : 0;
                $types[] = ParameterType::INTEGER;
            } elseif ($colMeta['type'] === BackupSchemaDefinition::COL_INT) {
                $params[] = is_int($value) ? $value : (int) $value;
                $types[] = ParameterType::INTEGER;
            } else {
                $params[] = (string) $value;
                $types[] = ParameterType::STRING;
            }
        }

        $sql = sprintf(
            'INSERT INTO %s (%s) VALUES (%s)',
            $quotedTable,
            implode(', ', $quotedCols),
            implode(', ', $placeholders),
        );

        $connection->executeStatement($sql, $params, $types);
    }

    private function isSetupAlreadyCompleted(): bool
    {
        $connection = $this->entityManager->getConnection();

        try {
            $schemaManager = $connection->createSchemaManager();
            if (!$schemaManager->tablesExist(['users'])) {
                return false;
            }

            if ((int) $connection->fetchOne('SELECT COUNT(*) FROM users') > 0) {
                return true;
            }

            if ($schemaManager->tablesExist(['app_settings'])) {
                $completedAt = $connection->fetchOne(
                    'SELECT setting_value FROM app_settings WHERE setting_key = :key',
                    ['key' => SetupService::KEY_SETUP_COMPLETED_AT],
                );

                return is_string($completedAt) && trim($completedAt) !== '';
            }

            return false;
        } catch (Throwable) {
            return false;
        }
    }

    private function logRestoreFailureSafe(
        ?int $actorUserId,
        string $ipAddress,
        bool $isSetupContext,
        string $reason,
        DateTimeImmutable $utcNow,
    ): void {
        try {
            $schemaManager = $this->entityManager->getConnection()->createSchemaManager();
            if (!$schemaManager->tablesExist(['audit_logs'])) {
                return;
            }

            $this->auditLogger->log(
                eventType: $isSetupContext ? 'setup.backup_restore_failed' : 'backup.restore_failed',
                severity: AuditSeverity::Warning,
                actorUserId: $actorUserId,
                ipAddress: $ipAddress,
                targetType: 'backup',
                targetId: $isSetupContext ? 'setup_restore' : 'admin_restore',
                details: ['reason' => $reason],
                occurredAt: $utcNow,
            );
        } catch (Throwable) {
            // Graceful Degradation bei noch leerer DB im Setup
        }
    }

    private function base64UrlDecode(string $encoded): ?string
    {
        if ($encoded === '' || preg_match('/^[A-Za-z0-9\-_]+$/', $encoded) !== 1) {
            return null;
        }

        $remainder = strlen($encoded) % 4;
        if ($remainder === 1) {
            return null;
        }

        $padded = $remainder === 0 ? $encoded : $encoded . str_repeat('=', 4 - $remainder);
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);

        return $decoded !== false ? $decoded : null;
    }
}
