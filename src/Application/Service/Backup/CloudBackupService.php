<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\NotificationMessage;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Cron\CronCloudBackupRunnerInterface;
use App\Application\Service\Cron\CronCloudBackupSummary;
use App\Application\Service\SettingsService;
use App\Domain\Entity\CloudBackupTarget;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\CloudBackupProvider;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\CloudBackup\CloudBackupAdapterRegistry;
use App\Infrastructure\CloudBackup\CloudBackupException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Logging\LogSanitizer;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use JsonException;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Orchestrierungs-Service für automatisierte Multi-Cloud-Backups (E-017).
 *
 * Sicherheitskontrollen (OWASP ASVS 5.0.0 L2):
 * - V8.2.1: Alle Admin-Schreib-/Leseaktionen über `AuthorizationService::assertAdmin()`
 * - V11.3.2 / V13.3.1: Passphrase in `app_settings` und Ziel-Zugangsdaten in `cloud_backup_targets.config_enc`
 *   werden ausschließlich libsodium-AEAD-verschlüsselt mit kontextgebundener AAD gespeichert;
 *   Klartext-Secrets werden niemals an die UI zurückgegeben.
 * - V16.1.1 / V16.2.5: Audit-Log für alle Konfigurations-, Test- und Backup-Läufe ohne Secrets.
 */
final readonly class CloudBackupService implements CronCloudBackupRunnerInterface
{
    public const string SCHEDULE_DAILY = 'daily';
    public const string SCHEDULE_WEEKLY = 'weekly';

    /** @var list<string> */
    public const array ALLOWED_SCHEDULES = [
        self::SCHEDULE_DAILY,
        self::SCHEDULE_WEEKLY,
    ];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private BackupService $backupService,
        private CryptoService $cryptoService,
        private CloudBackupAdapterRegistry $adapterRegistry,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        private ?EmailNotificationAdapter $emailAdapter = null,
    ) {
    }

    /**
     * Liefert die globalen Cloud-Backup-Einstellungen (ohne Klartext-Passphrase).
     *
     * @return array{
     *   enabled: bool,
     *   schedule: string,
     *   weekday: int,
     *   time: string,
     *   timezone: string,
     *   has_passphrase: bool,
     *   notify_on_failure: bool,
     *   last_scheduled_slot: ?string
     * }
     */
    public function getSettings(): array
    {
        $schedule = $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_SCHEDULE, self::SCHEDULE_DAILY) ?? self::SCHEDULE_DAILY;
        if (!in_array($schedule, self::ALLOWED_SCHEDULES, true)) {
            $schedule = self::SCHEDULE_DAILY;
        }

        $weekday = $this->settingsService->getInt(SettingsService::KEY_CLOUD_BACKUP_WEEKDAY, 7);
        $weekday = max(1, min(7, $weekday));

        $time = $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_TIME, '03:00') ?? '03:00';
        if (preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $time) !== 1) {
            $time = '03:00';
        }

        $passphrase = $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_PASSPHRASE);

        return [
            'enabled' => $this->settingsService->getBool(SettingsService::KEY_CLOUD_BACKUP_ENABLED, false),
            'schedule' => $schedule,
            'weekday' => $weekday,
            'time' => $time,
            'timezone' => $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna',
            'has_passphrase' => is_string($passphrase) && $passphrase !== '',
            'notify_on_failure' => $this->settingsService->getBool(SettingsService::KEY_CLOUD_BACKUP_NOTIFY_ON_FAILURE, true),
            'last_scheduled_slot' => $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_LAST_SCHEDULED_SLOT),
        ];
    }

    /**
     * Speichert Zeitplan, Verschlüsselungs-Passphrase und Fehlerbenachrichtigung.
     *
     * @param array<string, mixed> $input
     */
    public function saveSettings(
        User $actor,
        array $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.settings', $ipAddress);

        $errors = [];
        $enabled = $this->parseBool($input['cloud_backup_enabled'] ?? false);
        $schedule = is_string($input['cloud_backup_schedule'] ?? null) ? trim($input['cloud_backup_schedule']) : self::SCHEDULE_DAILY;
        if (!in_array($schedule, self::ALLOWED_SCHEDULES, true)) {
            $errors[] = 'Ungültiger Zeitplan (nur täglich oder wöchentlich erlaubt).';
        }

        $weekdayRaw = $input['cloud_backup_weekday'] ?? 7;
        $weekday = is_numeric($weekdayRaw) ? (int) $weekdayRaw : 0;
        if ($weekday < 1 || $weekday > 7) {
            $errors[] = 'Ungültiger Wochentag (1 = Montag bis 7 = Sonntag).';
        }

        $time = is_string($input['cloud_backup_time'] ?? null) ? trim($input['cloud_backup_time']) : '03:00';
        if (preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $time) !== 1) {
            $errors[] = 'Bitte eine gültige Uhrzeit im Format HH:MM angeben (z. B. 03:00).';
        }

        $notifyOnFailure = $this->parseBool($input['cloud_backup_notify_on_failure'] ?? false);

        $newPassphrase = is_string($input['cloud_backup_passphrase'] ?? null) ? $input['cloud_backup_passphrase'] : '';
        $newPassphraseConfirm = is_string($input['cloud_backup_passphrase_confirm'] ?? null) ? $input['cloud_backup_passphrase_confirm'] : '';
        $existingPassphrase = $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_PASSPHRASE);
        $hasExistingPassphrase = is_string($existingPassphrase) && $existingPassphrase !== '';

        if ($newPassphrase !== '' || $newPassphraseConfirm !== '') {
            if (str_contains($newPassphrase, "\x00")) {
                $errors[] = 'Die Backup-Passphrase darf keine Nullbytes enthalten.';
            }
            $len = mb_strlen($newPassphrase, 'UTF-8');
            if ($len < BackupSchemaDefinition::MIN_PASSWORD_LENGTH) {
                $errors[] = sprintf(
                    'Die Cloud-Backup-Passphrase muss mindestens %d Zeichen lang sein.',
                    BackupSchemaDefinition::MIN_PASSWORD_LENGTH,
                );
            } elseif ($len > BackupSchemaDefinition::MAX_PASSWORD_LENGTH) {
                $errors[] = sprintf(
                    'Die Cloud-Backup-Passphrase darf maximal %d Zeichen lang sein.',
                    BackupSchemaDefinition::MAX_PASSWORD_LENGTH,
                );
            }
            if ($newPassphrase !== $newPassphraseConfirm) {
                $errors[] = 'Cloud-Backup-Passphrase und Bestätigung stimmen nicht überein.';
            }
        } elseif ($enabled && !$hasExistingPassphrase) {
            $errors[] = 'Für automatische Cloud-Backups muss eine Verschlüsselungs-Passphrase (mind. 12 Zeichen) hinterlegt sein.';
        }

        if ($errors !== []) {
            throw new BackupValidationException($errors);
        }

        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_ENABLED, $enabled ? '1' : '0');
        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_SCHEDULE, $schedule);
        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_WEEKDAY, (string) $weekday);
        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_TIME, $time);
        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_NOTIFY_ON_FAILURE, $notifyOnFailure ? '1' : '0');

        $passphraseUpdated = false;
        if ($newPassphrase !== '') {
            $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_PASSPHRASE, $newPassphrase, true);
            $passphraseUpdated = true;
        }

        $this->auditLogger->log(
            eventType: 'backup.cloud.settings_updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'cloud_backup',
            targetId: 'settings',
            details: [
                'enabled' => $enabled,
                'schedule' => $schedule,
                'weekday' => $weekday,
                'time' => $time,
                'notify_on_failure' => $notifyOnFailure,
                'passphrase_updated' => $passphraseUpdated,
            ],
            occurredAt: $now,
        );
    }

    /**
     * Listet alle konfigurierten Cloud-Backup-Ziele mit redigierten/maskierten Zugangsdaten.
     *
     * @return list<array<string, mixed>>
     */
    public function listTargets(User $actor, string $ipAddress): array
    {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.view', $ipAddress);

        /** @var list<CloudBackupTarget> $targets */
        $targets = $this->entityManager->getRepository(CloudBackupTarget::class)->findBy([], ['id' => 'ASC']);
        $result = [];

        foreach ($targets as $target) {
            $result[] = $this->buildRedactedTargetView($target);
        }

        return $result;
    }

    /**
     * Erstellt oder aktualisiert ein Cloud-Backup-Ziel.
     *
     * @param array<string, mixed> $input
     */
    public function saveTarget(
        User $actor,
        ?int $targetId,
        array $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): CloudBackupTarget {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.target_save', $ipAddress);

        $existingTarget = null;
        $existingConfig = [];
        if ($targetId !== null) {
            $existingTarget = $this->entityManager->find(CloudBackupTarget::class, $targetId);
            if (!$existingTarget instanceof CloudBackupTarget) {
                throw new BackupValidationException(['Das ausgewählte Cloud-Backup-Ziel wurde nicht gefunden.']);
            }
            $existingConfig = $this->decryptTargetConfig($existingTarget);
        }

        $errors = [];
        $name = is_string($input['name'] ?? null) ? trim($input['name']) : '';
        if ($name === '' || mb_strlen($name, 'UTF-8') > 100) {
            $errors[] = 'Bitte einen gültigen Zielnamen (1–100 Zeichen) angeben.';
        }

        $providerRaw = is_string($input['provider'] ?? null) ? trim($input['provider']) : '';
        $provider = $existingTarget !== null
            ? $existingTarget->getProvider()
            : CloudBackupProvider::tryFrom($providerRaw);
        if (!$provider instanceof CloudBackupProvider) {
            $errors[] = 'Ungültiger Cloud-Provider ausgewählt.';
            throw new BackupValidationException($errors);
        }

        $retentionRaw = $input['retention_count'] ?? CloudBackupTarget::DEFAULT_RETENTION_COUNT;
        $retentionCount = is_numeric($retentionRaw) ? (int) $retentionRaw : 0;
        if ($retentionCount < CloudBackupTarget::MIN_RETENTION_COUNT || $retentionCount > CloudBackupTarget::MAX_RETENTION_COUNT) {
            $errors[] = sprintf(
                'Aufbewahrung (Rotation) muss zwischen %d und %d Backups liegen.',
                CloudBackupTarget::MIN_RETENTION_COUNT,
                CloudBackupTarget::MAX_RETENTION_COUNT,
            );
        }

        $isEnabled = $this->parseBool($input['is_enabled'] ?? false);
        $config = $this->buildAndValidateProviderConfig($provider, $input, $existingConfig, $errors);

        if ($errors !== []) {
            throw new BackupValidationException($errors);
        }

        try {
            $configJson = json_encode($config, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            throw new BackupException('Cloud-Ziel-Konfiguration konnte nicht serialisiert werden.');
        }

        $configEnc = $this->cryptoService->encrypt($configJson, CloudBackupTarget::buildConfigAad($provider));
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        if ($existingTarget instanceof CloudBackupTarget) {
            $existingTarget->setName($name, $utcNow);
            $existingTarget->setRetentionCount($retentionCount, $utcNow);
            $existingTarget->setEnabled($isEnabled, $utcNow);
            $existingTarget->setConfigEnc($configEnc, $utcNow);
            $target = $existingTarget;
        } else {
            $target = new CloudBackupTarget(
                name: $name,
                provider: $provider,
                configEnc: $configEnc,
                retentionCount: $retentionCount,
                isEnabled: $isEnabled,
                now: $utcNow,
            );
            $this->entityManager->persist($target);
        }

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: $existingTarget instanceof CloudBackupTarget ? 'backup.cloud.target_updated' : 'backup.cloud.target_created',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'cloud_backup_target',
            targetId: (string) ($target->getId() ?? 0),
            details: [
                'provider' => $provider->value,
                'is_enabled' => $isEnabled,
                'retention_count' => $retentionCount,
            ],
            occurredAt: $utcNow,
        );

        return $target;
    }

    public function deleteTarget(
        User $actor,
        int $targetId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.target_delete', $ipAddress);

        $target = $this->entityManager->find(CloudBackupTarget::class, $targetId);
        if (!$target instanceof CloudBackupTarget) {
            throw new BackupValidationException(['Das ausgewählte Cloud-Backup-Ziel wurde nicht gefunden.']);
        }

        $provider = $target->getProvider()->value;
        $this->entityManager->remove($target);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'backup.cloud.target_deleted',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'cloud_backup_target',
            targetId: (string) $targetId,
            details: ['provider' => $provider],
            occurredAt: $now,
        );
    }

    /**
     * Testet Verbindung und Zugangsdaten eines einzelnen Cloud-Backup-Ziels.
     */
    public function testTargetConnection(
        User $actor,
        int $targetId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): string {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.target_test', $ipAddress);

        $target = $this->entityManager->find(CloudBackupTarget::class, $targetId);
        if (!$target instanceof CloudBackupTarget) {
            throw new BackupValidationException(['Das ausgewählte Cloud-Backup-Ziel wurde nicht gefunden.']);
        }

        $config = $this->decryptTargetConfig($target);
        $adapter = $this->adapterRegistry->get($target->getProvider());

        try {
            $message = $adapter->testConnection($config);
        } catch (CloudBackupException $e) {
            $this->auditLogger->log(
                eventType: 'backup.cloud.target_test_failed',
                severity: AuditSeverity::Warning,
                actorUserId: $actor->getId(),
                ipAddress: $ipAddress,
                targetType: 'cloud_backup_target',
                targetId: (string) $targetId,
                details: [
                    'provider' => $target->getProvider()->value,
                    'error' => LogSanitizer::sanitizeString($e->getMessage(), 200),
                ],
                occurredAt: $now,
            );
            throw $e;
        }

        $this->auditLogger->log(
            eventType: 'backup.cloud.target_test_ok',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'cloud_backup_target',
            targetId: (string) $targetId,
            details: ['provider' => $target->getProvider()->value],
            occurredAt: $now,
        );

        return $message;
    }

    /**
     * Startet einen manuellen Multi-Cloud-Backup-Lauf an alle aktiven Ziele.
     */
    public function runManualBackup(
        User $actor,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): CloudBackupRunResult {
        $this->authorizationService->assertAdmin($actor, 'backup.cloud.run', $ipAddress);

        return $this->executeBackupRun(
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            trigger: 'manual',
            now: $now,
        );
    }

    /**
     * Cron-Stufe: Prüft ob ein geplantes Cloud-Backup fällig ist und führt es aus.
     */
    public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 6): CronCloudBackupSummary
    {
        $settings = $this->getSettings();
        if (!$settings['enabled']) {
            return new CronCloudBackupSummary(executed: false, skippedReason: 'disabled');
        }

        if (!$settings['has_passphrase']) {
            return new CronCloudBackupSummary(executed: false, skippedReason: 'missing_passphrase');
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $slotKey = $this->computeDueSlotKey($utcNow, $settings['schedule'], $settings['weekday'], $settings['time'], $settings['timezone']);
        if ($slotKey === null || $settings['last_scheduled_slot'] === $slotKey) {
            return new CronCloudBackupSummary(executed: false, skippedReason: 'not_due');
        }

        // Slot vor dem Lauf reservieren, damit ein fehlgeschlagenes Ziel nicht jede Minute erneut feuert
        $this->settingsService->set(SettingsService::KEY_CLOUD_BACKUP_LAST_SCHEDULED_SLOT, $slotKey);

        try {
            $result = $this->executeBackupRun(
                actorUserId: null,
                ipAddress: null,
                trigger: 'scheduled',
                now: $utcNow,
            );
        } catch (Throwable $e) {
            $this->logger->error('cloud_backup.scheduled_failed', [
                'exception' => $e::class,
                'message' => LogSanitizer::sanitizeString($e->getMessage(), 250),
            ]);
            if ($settings['notify_on_failure']) {
                $this->notifyAdminsOfFailure(
                    summaryText: 'Geplantes Cloud-Backup konnte nicht erstellt werden: ' . LogSanitizer::sanitizeString($e->getMessage(), 250),
                    occurredAt: $utcNow,
                );
            }

            return new CronCloudBackupSummary(
                executed: true,
                succeededTargets: 0,
                failedTargets: 1,
                failed: true,
            );
        }

        return new CronCloudBackupSummary(
            executed: true,
            succeededTargets: $result->succeededTargets,
            failedTargets: $result->failedTargets,
            failed: $result->failedTargets > 0,
        );
    }

    /**
     * Berechnet den aktuellen Zeitplan-Slot (z. B. `2026-12-13` oder `2026-W50`), falls die
     * konfigurierte Uhrzeit (und ggf. der Wochentag) in der System-Zeitzone bereits erreicht wurde.
     */
    public function computeDueSlotKey(
        DateTimeImmutable $utcNow,
        string $schedule,
        int $weekday,
        string $time,
        string $timezoneName,
    ): ?string {
        try {
            $tz = new DateTimeZone($timezoneName);
        } catch (Throwable) {
            $tz = new DateTimeZone('UTC');
        }

        $localNow = $utcNow->setTimezone($tz);
        $currentHm = $localNow->format('H:i');

        if ($schedule === self::SCHEDULE_WEEKLY) {
            $currentWeekday = (int) $localNow->format('N');
            if ($currentWeekday !== $weekday || $currentHm < $time) {
                return null;
            }

            return $localNow->format('o-\WW');
        }

        if ($currentHm < $time) {
            return null;
        }

        return $localNow->format('Y-m-d');
    }

    /**
     * @return array<string, mixed>
     */
    public function decryptTargetConfig(CloudBackupTarget $target): array
    {
        $aad = CloudBackupTarget::buildConfigAad($target->getProvider());
        $plain = $this->cryptoService->decrypt($target->getConfigEnc(), $aad);

        try {
            $decoded = json_decode($plain, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        return is_array($decoded) ? $decoded : [];
    }

    private function executeBackupRun(
        ?int $actorUserId,
        ?string $ipAddress,
        string $trigger,
        ?DateTimeImmutable $now = null,
    ): CloudBackupRunResult {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $passphrase = $this->settingsService->get(SettingsService::KEY_CLOUD_BACKUP_PASSPHRASE);
        if (!is_string($passphrase) || $passphrase === '') {
            throw new BackupValidationException([
                'Keine Cloud-Backup-Passphrase konfiguriert. Bitte zuerst unter „Automatisierte Cloud-Backups“ hinterlegen.',
            ]);
        }

        /** @var list<CloudBackupTarget> $enabledTargets */
        $enabledTargets = $this->entityManager->getRepository(CloudBackupTarget::class)->findBy(
            ['isEnabled' => true],
            ['id' => 'ASC'],
        );
        if ($enabledTargets === []) {
            throw new BackupValidationException([
                'Es ist kein aktives Cloud-Backup-Ziel konfiguriert.',
            ]);
        }

        $archive = $this->backupService->createScheduledEncryptedBackup(
            backupPassword: $passphrase,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            now: $utcNow,
        );

        $succeeded = 0;
        $failed = 0;
        $deletedOldTotal = 0;
        $targetResults = [];
        $failureLines = [];

        foreach ($enabledTargets as $target) {
            $targetId = $target->getId() ?? 0;
            $provider = $target->getProvider();
            $deletedOld = 0;

            try {
                $config = $this->decryptTargetConfig($target);
                $adapter = $this->adapterRegistry->get($provider);
                $uploaded = $adapter->uploadBackup($config, $archive->filename, $archive->content);

                // Automatische Rotation: neueste $retentionCount Backups behalten
                $deletedOld = $this->pruneOldBackups($adapter, $config, $target->getRetentionCount());
                $deletedOldTotal += $deletedOld;

                $target->recordSuccess($uploaded->filename, $archive->sizeBytes, $utcNow);
                $succeeded++;
                $targetResults[] = [
                    'target_id' => $targetId,
                    'name' => $target->getName(),
                    'provider' => $provider->value,
                    'status' => 'ok',
                    'message' => sprintf('Hochgeladen (%d Bytes, %d alte Backups entfernt).', $archive->sizeBytes, $deletedOld),
                    'deleted_old' => $deletedOld,
                ];
            } catch (Throwable $e) {
                $safeError = LogSanitizer::sanitizeString($e->getMessage(), 300);
                $target->recordFailure($safeError, $utcNow);
                $failed++;
                $failureLines[] = sprintf('- %s (%s): %s', $target->getName(), $provider->shortLabel(), $safeError);
                $targetResults[] = [
                    'target_id' => $targetId,
                    'name' => $target->getName(),
                    'provider' => $provider->value,
                    'status' => 'error',
                    'message' => $safeError,
                    'deleted_old' => 0,
                ];
            }
        }

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'backup.cloud.run',
            severity: $failed > 0 ? AuditSeverity::Warning : AuditSeverity::Info,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'cloud_backup',
            targetId: $trigger,
            details: [
                'archive_filename' => $archive->filename,
                'archive_bytes' => $archive->sizeBytes,
                'succeeded_targets' => $succeeded,
                'failed_targets' => $failed,
                'deleted_old' => $deletedOldTotal,
            ],
            occurredAt: $utcNow,
        );

        if ($failed > 0 && $this->settingsService->getBool(SettingsService::KEY_CLOUD_BACKUP_NOTIFY_ON_FAILURE, true)) {
            $summaryText = sprintf(
                "Cloud-Backup-Lauf (%s): %d von %d Zielen fehlgeschlagen.\n\nBetroffene Ziele:\n%s",
                $trigger === 'scheduled' ? 'geplant' : 'manuell',
                $failed,
                $succeeded + $failed,
                implode("\n", $failureLines),
            );
            $this->notifyAdminsOfFailure($summaryText, $utcNow);
        }

        return new CloudBackupRunResult(
            archiveFilename: $archive->filename,
            archiveBytes: $archive->sizeBytes,
            succeededTargets: $succeeded,
            failedTargets: $failed,
            deletedOldCount: $deletedOldTotal,
            targetResults: $targetResults,
        );
    }

    /**
     * @param array<string, mixed> $config
     */
    private function pruneOldBackups(
        \App\Infrastructure\CloudBackup\CloudBackupStorageAdapterInterface $adapter,
        array $config,
        int $retentionCount,
    ): int {
        $keep = max(CloudBackupTarget::MIN_RETENTION_COUNT, $retentionCount);
        try {
            $files = $adapter->listBackups($config);
        } catch (Throwable $e) {
            $this->logger->warning('cloud_backup.rotation_list_failed', [
                'provider' => $adapter->getProvider()->value,
                'message' => LogSanitizer::sanitizeString($e->getMessage(), 200),
            ]);

            return 0;
        }

        if (count($files) <= $keep) {
            return 0;
        }

        $deleted = 0;
        $toDelete = array_slice($files, $keep);
        foreach ($toDelete as $oldFile) {
            try {
                $adapter->deleteBackup($config, $oldFile->remoteId);
                $deleted++;
            } catch (Throwable $e) {
                $this->logger->warning('cloud_backup.rotation_delete_failed', [
                    'provider' => $adapter->getProvider()->value,
                    'filename' => $oldFile->filename,
                    'message' => LogSanitizer::sanitizeString($e->getMessage(), 200),
                ]);
            }
        }

        return $deleted;
    }

    private function notifyAdminsOfFailure(string $summaryText, DateTimeImmutable $occurredAt): void
    {
        if ($this->emailAdapter === null) {
            return;
        }

        /** @var list<User> $admins */
        $admins = $this->entityManager->getRepository(User::class)->findBy([
            'role' => UserRole::Admin,
            'isActive' => true,
        ]);

        if ($admins === []) {
            return;
        }

        $message = new NotificationMessage(
            eventType: NotificationEventType::Warning,
            title: 'Cloud-Backup fehlgeschlagen',
            body: $summaryText,
            context: [
                'reason' => $summaryText,
            ],
            occurredAt: $occurredAt,
        );

        foreach ($admins as $admin) {
            try {
                $this->emailAdapter->send(['to' => $admin->getEmail()], $message);
            } catch (Throwable $e) {
                $this->logger->warning('cloud_backup.failure_mail_error', [
                    'admin_id' => $admin->getId(),
                    'message' => LogSanitizer::sanitizeString($e->getMessage(), 200),
                ]);
            }
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function buildRedactedTargetView(CloudBackupTarget $target): array
    {
        $config = [];
        try {
            $config = $this->decryptTargetConfig($target);
        } catch (Throwable) {
            // Defekte Verschlüsselung nicht abstürzen lassen
        }

        $provider = $target->getProvider();
        $safeConfig = match ($provider) {
            CloudBackupProvider::GoogleDrive => [
                'client_id' => is_string($config['client_id'] ?? null) ? $config['client_id'] : '',
                'folder_name' => is_string($config['folder_name'] ?? null) ? $config['folder_name'] : '',
                'folder_id' => is_string($config['folder_id'] ?? null) ? $config['folder_id'] : '',
                'has_client_secret' => is_string($config['client_secret'] ?? null) && $config['client_secret'] !== '',
                'has_refresh_token' => is_string($config['refresh_token'] ?? null) && $config['refresh_token'] !== '',
            ],
            CloudBackupProvider::Dropbox => [
                'client_id' => is_string($config['client_id'] ?? null) ? $config['client_id'] : '',
                'folder_path' => is_string($config['folder_path'] ?? null) ? $config['folder_path'] : '',
                'has_client_secret' => is_string($config['client_secret'] ?? null) && $config['client_secret'] !== '',
                'has_refresh_token' => is_string($config['refresh_token'] ?? null) && $config['refresh_token'] !== '',
            ],
            CloudBackupProvider::S3 => [
                'endpoint' => is_string($config['endpoint'] ?? null) ? $config['endpoint'] : '',
                'region' => is_string($config['region'] ?? null) ? $config['region'] : '',
                'bucket' => is_string($config['bucket'] ?? null) ? $config['bucket'] : '',
                'prefix' => is_string($config['prefix'] ?? null) ? $config['prefix'] : '',
                'access_key_id' => is_string($config['access_key_id'] ?? null) ? $config['access_key_id'] : '',
                'has_secret_access_key' => is_string($config['secret_access_key'] ?? null) && $config['secret_access_key'] !== '',
            ],
            CloudBackupProvider::WebDav => [
                'url' => is_string($config['url'] ?? null) ? $config['url'] : '',
                'username' => is_string($config['username'] ?? null) ? $config['username'] : '',
                'has_password' => is_string($config['password'] ?? null) && $config['password'] !== '',
            ],
        };

        return [
            'id' => $target->getId(),
            'name' => $target->getName(),
            'provider' => $provider->value,
            'provider_label' => $provider->shortLabel(),
            'supports_oauth' => $provider->supportsOAuth(),
            'is_enabled' => $target->isEnabled(),
            'retention_count' => $target->getRetentionCount(),
            'last_status' => $target->getLastStatus(),
            'last_run_at' => $target->getLastRunAt()?->format('Y-m-d\TH:i:s\Z'),
            'last_backup_filename' => $target->getLastBackupFilename(),
            'last_backup_bytes' => $target->getLastBackupBytes(),
            'last_error' => $target->getLastError(),
            'config' => $safeConfig,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     * @param list<string> $errors
     *
     * @return array<string, string>
     */
    private function buildAndValidateProviderConfig(
        CloudBackupProvider $provider,
        array $input,
        array $existing,
        array &$errors,
    ): array {
        return match ($provider) {
            CloudBackupProvider::GoogleDrive => $this->validateGoogleDriveConfig($input, $existing, $errors),
            CloudBackupProvider::Dropbox => $this->validateDropboxConfig($input, $existing, $errors),
            CloudBackupProvider::S3 => $this->validateS3Config($input, $existing, $errors),
            CloudBackupProvider::WebDav => $this->validateWebDavConfig($input, $existing, $errors),
        };
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     * @param list<string> $errors
     *
     * @return array<string, string>
     */
    private function validateGoogleDriveConfig(array $input, array $existing, array &$errors): array
    {
        $clientId = $this->strInput($input, 'client_id');
        $clientSecret = $this->secretInput($input, 'client_secret', $existing);
        $refreshToken = $this->secretInput($input, 'refresh_token', $existing);
        $folderName = $this->strInput($input, 'folder_name');
        $folderId = $this->strInput($input, 'folder_id');

        if ($clientId === '') {
            $errors[] = 'Google OAuth2 Client-ID ist erforderlich.';
        }
        if ($clientSecret === '') {
            $errors[] = 'Google OAuth2 Client-Secret ist erforderlich.';
        }
        if ($folderName !== '' && (mb_strlen($folderName, 'UTF-8') > 100 || preg_match('/[\x00-\x1F\x7F\/\\\\]/', $folderName) === 1)) {
            $errors[] = 'Ungültiger Google-Drive-Ordnername (max. 100 Zeichen, keine Schrägstriche oder Steuerzeichen).';
        }
        if ($folderId !== '' && preg_match('/^[A-Za-z0-9_-]{3,128}$/', $folderId) !== 1) {
            $errors[] = 'Ungültige Google-Drive-Ordner-ID (nur Buchstaben, Ziffern, - und _).';
        }

        return [
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
            'refresh_token' => $refreshToken,
            'folder_name' => $folderName,
            'folder_id' => $folderId,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     * @param list<string> $errors
     *
     * @return array<string, string>
     */
    private function validateDropboxConfig(array $input, array $existing, array &$errors): array
    {
        $clientId = $this->strInput($input, 'client_id');
        $clientSecret = $this->secretInput($input, 'client_secret', $existing);
        $refreshToken = $this->secretInput($input, 'refresh_token', $existing);
        $folderPath = $this->strInput($input, 'folder_path');

        if ($clientId === '') {
            $errors[] = 'Dropbox App-Key (Client-ID) ist erforderlich.';
        }
        if ($clientSecret === '') {
            $errors[] = 'Dropbox App-Secret ist erforderlich.';
        }
        if ($folderPath !== '' && (str_contains($folderPath, '..') || preg_match('/[\x00-\x1F\x7F]/', $folderPath) === 1)) {
            $errors[] = 'Ungültiger Dropbox-Zielpfad.';
        }

        return [
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
            'refresh_token' => $refreshToken,
            'folder_path' => $folderPath,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     * @param list<string> $errors
     *
     * @return array<string, string>
     */
    private function validateS3Config(array $input, array $existing, array &$errors): array
    {
        $endpoint = $this->strInput($input, 'endpoint');
        $region = strtolower($this->strInput($input, 'region'));
        $bucket = $this->strInput($input, 'bucket');
        $prefix = $this->strInput($input, 'prefix');
        $accessKeyId = $this->strInput($input, 'access_key_id');
        $secretAccessKey = $this->secretInput($input, 'secret_access_key', $existing);

        $this->validateHttpsEndpointSyntax($endpoint, 'S3-Endpoint', $errors);
        if ($region === '' || preg_match('/^[a-z0-9-]{2,32}$/', $region) !== 1) {
            $errors[] = 'Bitte eine gültige S3-Region angeben (z. B. eu-central-1 oder auto).';
        }
        if ($bucket === '' || preg_match('/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $bucket) !== 1) {
            $errors[] = 'Bitte einen gültigen S3-Bucket-Namen angeben.';
        }
        if ($prefix !== '' && (str_contains($prefix, '..') || preg_match('/[\x00-\x1F\x7F]/', $prefix) === 1)) {
            $errors[] = 'Ungültiger S3-Präfix.';
        }
        if ($accessKeyId === '') {
            $errors[] = 'S3 Access Key ID ist erforderlich.';
        }
        if ($secretAccessKey === '') {
            $errors[] = 'S3 Secret Access Key ist erforderlich.';
        }

        return [
            'endpoint' => rtrim($endpoint, '/'),
            'region' => $region,
            'bucket' => $bucket,
            'prefix' => trim($prefix, '/'),
            'access_key_id' => $accessKeyId,
            'secret_access_key' => $secretAccessKey,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     * @param list<string> $errors
     *
     * @return array<string, string>
     */
    private function validateWebDavConfig(array $input, array $existing, array &$errors): array
    {
        $url = $this->strInput($input, 'url');
        $username = $this->strInput($input, 'username');
        $password = $this->secretInput($input, 'password', $existing);

        $this->validateHttpsEndpointSyntax($url, 'WebDAV-URL', $errors);
        if ($username === '') {
            $errors[] = 'WebDAV-Benutzername ist erforderlich.';
        }
        if ($password === '') {
            $errors[] = 'WebDAV-Passwort ist erforderlich.';
        }

        return [
            'url' => rtrim($url, '/'),
            'username' => $username,
            'password' => $password,
        ];
    }

    /**
     * @param list<string> $errors
     */
    private function validateHttpsEndpointSyntax(string $url, string $label, array &$errors): void
    {
        if ($url === '' || !str_starts_with(strtolower($url), 'https://')) {
            $errors[] = sprintf('%s muss eine verschlüsselte https://-URL sein.', $label);

            return;
        }
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['host']) || $parts['host'] === '') {
            $errors[] = sprintf('%s ist keine gültige HTTPS-URL.', $label);

            return;
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            $errors[] = sprintf('%s darf keine eingebetteten Zugangsdaten (user:pass@host) enthalten.', $label);

            return;
        }
        $host = strtolower(trim($parts['host'], '[]'));
        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal') || $host === '127.0.0.1' || $host === '::1') {
            $errors[] = sprintf('%s darf nicht auf lokale oder interne Hosts zeigen.', $label);
        }
    }

    /**
     * @param array<string, mixed> $input
     */
    private function strInput(array $input, string $key): string
    {
        return is_string($input[$key] ?? null) ? trim($input[$key]) : '';
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     */
    private function secretInput(array $input, string $key, array $existing): string
    {
        $incoming = is_string($input[$key] ?? null) ? trim($input[$key]) : '';
        if ($incoming !== '') {
            return $incoming;
        }

        return is_string($existing[$key] ?? null) ? $existing[$key] : '';
    }

    private function parseBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return is_string($value) && in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
    }
}
