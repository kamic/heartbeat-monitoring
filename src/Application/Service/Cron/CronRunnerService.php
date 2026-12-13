<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

use App\Application\Service\Background\CheckEvaluatorService;
use App\Application\Service\Background\DailyDigestService;
use App\Application\Service\Background\RetentionService;
use App\Application\Service\Background\WatchdogService;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\Heartbeat\ImapPollResult;
use App\Application\Service\SettingsService;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Logging\LogSanitizer;
use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Orchestrierungs-Service für den externen Cron-Endpunkt `POST /cron/run` (ADR-11, T5.5).
 *
 * Umgesetzte Sicherheits- & Betriebs-Anforderungen (OWASP ASVS 5.0.0 V2.3.4, V11.2.4, V15.1.3, V15.2.2, V16.5.2):
 * - Konstante-Zeit-Token-Verifikation (`hash_equals`) gegen SHA-256-Hash in `app_settings` (`cron.token_hash`)
 * - Atomarer DB-Mutex (`cron_locks`) verhindert parallele Mehrfachausführungen (`skipped_locked`)
 * - Zeitbudget-Steuerung (Standard 12 s, hartes Maximum 14 s < 15 s) über alle geordneten Stufen:
 *   1. IMAP-Polling (falls aktiviert & Poll-Intervall abgelaufen, max. 5 s)
 *   2. Check-Evaluierung (`CheckEvaluatorService` – Kernstufe, läuft immer bei erworbenem Lock)
 *   3. Outbound-Watchdog (`WatchdogService`)
 *   4. Täglicher Kurzbericht (`DailyDigestService`)
 *   5. Retention-Pruning (`RetentionService`)
 *   6. 1× täglicher Komponenten-Update- & CVE-Check (optionaler Hook für T5.6)
 * - Graceful Degradation (`V16.5.2`): Fehler einer Stufe blockieren weder Folgestufen noch die Lock-Freigabe
 */
final readonly class CronRunnerService
{
    public const float DEFAULT_TIME_BUDGET_SECONDS = 12.0;
    public const float MAX_TIME_BUDGET_SECONDS = 14.0;
    public const int SLOW_RUN_WARNING_MS = 5000;
    public const int LOCK_TTL_SECONDS = CronLockService::DEFAULT_TTL_SECONDS;
    public const int IMAP_STAGE_MAX_SECONDS = 5;
    public const int UPDATE_CHECK_STAGE_MAX_SECONDS = 3;
    public const int CLOUD_BACKUP_STAGE_MAX_SECONDS = 6;
    private const int MAX_LOG_MESSAGE_LENGTH = 300;

    private const float MIN_BUDGET_FOR_WATCHDOG_SECONDS = 1.0;
    private const float MIN_BUDGET_FOR_DIGEST_SECONDS = 1.0;
    private const float MIN_BUDGET_FOR_RETENTION_SECONDS = 0.5;
    private const float MIN_BUDGET_FOR_UPDATES_SECONDS = 1.5;
    private const float MIN_BUDGET_FOR_CLOUD_BACKUP_SECONDS = 2.0;

    private const int DEFAULT_IMAP_POLL_INTERVAL_MINUTES = 2;
    private const int MIN_IMAP_POLL_INTERVAL_MINUTES = 1;
    private const int MAX_IMAP_POLL_INTERVAL_MINUTES = 60;

    /** @var Closure(): float */
    private Closure $monotonicClock;

    /**
     * @param (callable(): float)|null $monotonicClock Optionaler monotoner Zeitgeber für deterministische Zeitbudget-Tests
     */
    public function __construct(
        private CronLockService $lockService,
        private SettingsService $settingsService,
        private CryptoService $cryptoService,
        private TokenGenerator $tokenGenerator,
        private ImapPollingService $imapPollingService,
        private CheckEvaluatorService $checkEvaluatorService,
        private WatchdogService $watchdogService,
        private DailyDigestService $dailyDigestService,
        private RetentionService $retentionService,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        private ?CronUpdateCheckRunnerInterface $updateCheckRunner = null,
        ?callable $monotonicClock = null,
        private ?CronCloudBackupRunnerInterface $cloudBackupRunner = null,
    ) {
        $this->monotonicClock = $monotonicClock !== null
            ? $monotonicClock(...)
            : static fn (): float => microtime(true);
    }

    /**
     * Prüft den `Authorization: Bearer <token>`-Header in konstanter Zeit (`hash_equals`, ASVS V11.2.4).
     */
    public function verifyBearerToken(?string $authorizationHeader): bool
    {
        $rawToken = $this->extractBearerToken($authorizationHeader);
        if ($rawToken === null) {
            return false;
        }

        $storedHash = strtolower(trim($this->settingsService->get(SettingsService::KEY_CRON_TOKEN_HASH) ?? ''));
        if (strlen($storedHash) !== 64 || !ctype_xdigit($storedHash)) {
            return false;
        }

        $candidateHash = $this->cryptoService->hashLookupToken($rawToken);

        return hash_equals($storedHash, $candidateHash);
    }

    /**
     * Rotiert den 256-Bit-CSPRNG-Cron-Token, speichert nur dessen SHA-256-Hash und gibt den neuen Klartext-Token einmalig zurück.
     */
    public function rotateCronToken(
        int $actorUserId,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): string {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $rawToken = $this->tokenGenerator->generateHexToken(32);
        $tokenHash = $this->cryptoService->hashLookupToken($rawToken);
        $this->settingsService->set(SettingsService::KEY_CRON_TOKEN_HASH, $tokenHash);

        $this->auditLogger->log(
            eventType: 'cron.token_rotated',
            severity: AuditSeverity::Info,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'app_setting',
            targetId: SettingsService::KEY_CRON_TOKEN_HASH,
            details: ['rotated' => true],
            occurredAt: $utcNow,
        );

        return $rawToken;
    }

    /**
     * Führt einen vollständigen, Mutex-gesicherten und zeitbudgetierten Cron-Durchlauf aus.
     */
    public function run(
        ?DateTimeImmutable $now = null,
        ?float $timeBudgetSeconds = null,
    ): CronRunResult {
        $startedAt = ($this->monotonicClock)();
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $budget = max(1.0, min(self::MAX_TIME_BUDGET_SECONDS, $timeBudgetSeconds ?? self::DEFAULT_TIME_BUDGET_SECONDS));
        $deadline = $startedAt + $budget;

        if (!$this->lockService->acquire(CronLockService::LOCK_MAIN, self::LOCK_TTL_SECONDS, $utcNow)) {
            $elapsedMs = $this->elapsedMs($startedAt);
            $this->logSafely(function () use ($utcNow, $elapsedMs): void {
                $this->logger->warning('cron.run.skipped_locked', [
                    'occurred_at_utc' => $utcNow->format('Y-m-d\TH:i:s\Z'),
                    'duration_ms' => $elapsedMs,
                ]);
            });

            return CronRunResult::skippedLocked($elapsedMs);
        }

        $checkedDevices = 0;
        $markedDown = 0;
        $remindersSent = 0;
        $imapStatus = 'disabled';
        $imapProcessed = 0;
        $imapDurationMs = 0;
        $evaluatorDurationMs = 0;
        $watchdogStatus = 'disabled';
        $watchdogDurationMs = 0;
        $digestStatus = 'disabled';
        $digestSent = 0;
        $digestDurationMs = 0;
        $retentionStatus = 'skipped';
        $prunedTotal = 0;
        $retentionDurationMs = 0;
        $updatesStatus = $this->updateCheckRunner === null ? 'disabled' : 'skipped';
        $updatesDurationMs = 0;
        $cloudBackupStatus = $this->cloudBackupRunner === null ? 'disabled' : 'skipped';
        $cloudBackupDurationMs = 0;
        $hadErrors = false;
        $budgetExceeded = false;

        try {
            // Stufe 1: Optionales IMAP-Heartbeat-Polling (max. 5 s, Intervall-gesteuert)
            $stageStart = ($this->monotonicClock)();
            [$imapStatus, $imapProcessed, $imapError, $imapBudgetHit] = $this->runImapStage($utcNow, $deadline);
            $imapDurationMs = $this->elapsedMs($stageStart);
            if ($imapError) {
                $hadErrors = true;
            }
            if ($imapBudgetHit) {
                $budgetExceeded = true;
            }

            // Stufe 2: Fälligkeitsprüfung aller Geräte (Kernstufe – läuft stets bei erworbenem Lock)
            $stageStart = ($this->monotonicClock)();
            try {
                $evalResult = $this->checkEvaluatorService->evaluate($utcNow);
                $checkedDevices = $evalResult->checkedDevices;
                $markedDown = $evalResult->markedDown;
                $remindersSent = $evalResult->remindersSent;
                if ($evalResult->errors > 0) {
                    $hadErrors = true;
                }
            } catch (Throwable $exception) {
                $hadErrors = true;
                $this->logStageError('CheckEvaluatorService', $exception, $this->elapsedMs($stageStart));
            }
            $evaluatorDurationMs = $this->elapsedMs($stageStart);

            // Stufe 3: Outbound-Watchdog (sofern Restbudget ausreicht)
            if ($this->remainingSeconds($deadline) >= self::MIN_BUDGET_FOR_WATCHDOG_SECONDS) {
                $stageStart = ($this->monotonicClock)();
                try {
                    $wdResult = $this->watchdogService->pingIfDue($utcNow);
                    if ($wdResult->attempted) {
                        $watchdogStatus = $wdResult->succeeded ? 'ok' : 'error';
                        if (!$wdResult->succeeded) {
                            $hadErrors = true;
                        }
                    } else {
                        $watchdogStatus = $wdResult->skippedReason === 'disabled' ? 'disabled' : 'skipped';
                    }
                } catch (Throwable $exception) {
                    $watchdogStatus = 'error';
                    $hadErrors = true;
                    $this->logStageError('WatchdogService', $exception, $this->elapsedMs($stageStart));
                }
                $watchdogDurationMs = $this->elapsedMs($stageStart);
            } else {
                $watchdogStatus = 'skipped_budget';
                $budgetExceeded = true;
            }

            // Stufe 4: Täglicher Statusbericht (idempotent 1×/Tag)
            if ($this->remainingSeconds($deadline) >= self::MIN_BUDGET_FOR_DIGEST_SECONDS) {
                $stageStart = ($this->monotonicClock)();
                try {
                    $digestResult = $this->dailyDigestService->sendIfDue($utcNow);
                    if ($digestResult->executed) {
                        $digestSent = $digestResult->sentCount;
                        $digestStatus = $digestResult->failedCount > 0 ? 'partial' : 'ok';
                        if ($digestResult->failedCount > 0) {
                            $hadErrors = true;
                        }
                    } else {
                        $digestStatus = $digestResult->skippedReason === 'disabled' ? 'disabled' : 'skipped';
                    }
                } catch (Throwable $exception) {
                    $digestStatus = 'error';
                    $hadErrors = true;
                    $this->logStageError('DailyDigestService', $exception, $this->elapsedMs($stageStart));
                }
                $digestDurationMs = $this->elapsedMs($stageStart);
            } else {
                $digestStatus = 'skipped_budget';
                $budgetExceeded = true;
            }

            // Stufe 5: Automatisches Datenbank-Pruning (idempotent 1×/UTC-Tag)
            if ($this->remainingSeconds($deadline) >= self::MIN_BUDGET_FOR_RETENTION_SECONDS) {
                $stageStart = ($this->monotonicClock)();
                try {
                    $retentionResult = $this->retentionService->pruneIfDue($utcNow);
                    if ($retentionResult->executed) {
                        $retentionStatus = 'ok';
                        $prunedTotal = $retentionResult->getTotalDeleted();
                    } else {
                        $retentionStatus = 'skipped';
                    }
                } catch (Throwable $exception) {
                    $retentionStatus = 'error';
                    $hadErrors = true;
                    $this->logStageError('RetentionService', $exception, $this->elapsedMs($stageStart));
                }
                $retentionDurationMs = $this->elapsedMs($stageStart);
            } else {
                $retentionStatus = 'skipped_budget';
                $budgetExceeded = true;
            }

            // Stufe 6: Optionaler 1× täglicher Komponenten- & CVE-Update-Check (ADR-14 / T5.6)
            if ($this->updateCheckRunner !== null) {
                $remaining = $this->remainingSeconds($deadline);
                if ($remaining >= self::MIN_BUDGET_FOR_UPDATES_SECONDS) {
                    $stageStart = ($this->monotonicClock)();
                    $stageTimeout = max(1, min(self::UPDATE_CHECK_STAGE_MAX_SECONDS, (int) floor($remaining)));
                    try {
                        $updateSummary = $this->updateCheckRunner->runIfDue($utcNow, $stageTimeout);
                        if ($updateSummary->failed) {
                            $updatesStatus = 'error';
                            $hadErrors = true;
                        } elseif ($updateSummary->executed) {
                            $updatesStatus = 'ok';
                        } else {
                            $updatesStatus = $updateSummary->skippedReason === 'disabled' ? 'disabled' : 'skipped';
                        }
                    } catch (Throwable $exception) {
                        $updatesStatus = 'error';
                        $hadErrors = true;
                        $this->logStageError('UpdateCheckRunner', $exception, $this->elapsedMs($stageStart));
                    }
                    $updatesDurationMs = $this->elapsedMs($stageStart);
                } else {
                    $updatesStatus = 'skipped_budget';
                    $budgetExceeded = true;
                }
            }

            // Stufe 7: Optionale geplante Multi-Cloud-Backups (E-017)
            if ($this->cloudBackupRunner !== null) {
                $remaining = $this->remainingSeconds($deadline);
                if ($remaining >= self::MIN_BUDGET_FOR_CLOUD_BACKUP_SECONDS) {
                    $stageStart = ($this->monotonicClock)();
                    $stageTimeout = max(2, min(self::CLOUD_BACKUP_STAGE_MAX_SECONDS, (int) floor($remaining)));
                    try {
                        $cloudSummary = $this->cloudBackupRunner->runIfDue($utcNow, $stageTimeout);
                        if ($cloudSummary->failed) {
                            $cloudBackupStatus = 'error';
                            $hadErrors = true;
                        } elseif ($cloudSummary->executed) {
                            $cloudBackupStatus = 'ok';
                        } else {
                            $cloudBackupStatus = $cloudSummary->skippedReason === 'disabled' ? 'disabled' : 'skipped';
                        }
                    } catch (Throwable $exception) {
                        $cloudBackupStatus = 'error';
                        $hadErrors = true;
                        $this->logStageError('CloudBackupRunner', $exception, $this->elapsedMs($stageStart));
                    }
                    $cloudBackupDurationMs = $this->elapsedMs($stageStart);
                } else {
                    $cloudBackupStatus = 'skipped_budget';
                    $budgetExceeded = true;
                }
            }
        } finally {
            $durationMs = $this->elapsedMs($startedAt);
            $finalStatus = ($hadErrors || $budgetExceeded)
                ? CronRunResult::STATUS_PARTIAL
                : CronRunResult::STATUS_OK;

            $result = new CronRunResult(
                status: $finalStatus,
                durationMs: $durationMs,
                checkedDevices: $checkedDevices,
                markedDown: $markedDown,
                remindersSent: $remindersSent,
                imapStatus: $imapStatus,
                imapProcessed: $imapProcessed,
                watchdogStatus: $watchdogStatus,
                digestStatus: $digestStatus,
                digestSent: $digestSent,
                retentionStatus: $retentionStatus,
                prunedTotal: $prunedTotal,
                updatesStatus: $updatesStatus,
                cloudBackupStatus: $cloudBackupStatus,
                budgetExceeded: $budgetExceeded,
            );

            try {
                $this->lockService->release(
                    lockName: CronLockService::LOCK_MAIN,
                    ranAt: $utcNow,
                    status: $finalStatus,
                    durationMs: $durationMs,
                    meta: $result->toCompactPayload(),
                );
            } catch (Throwable $releaseException) {
                $this->logSafely(function () use ($releaseException): void {
                    $this->logger->error('Freigabe des Cron-Locks fehlgeschlagen.', [
                        'exception' => $releaseException::class,
                        'exception_message' => LogSanitizer::sanitizeString(
                            $releaseException->getMessage(),
                            self::MAX_LOG_MESSAGE_LENGTH,
                        ),
                    ]);
                });
            }

            $isSlowRun = $durationMs >= self::SLOW_RUN_WARNING_MS;
            if ($finalStatus === CronRunResult::STATUS_PARTIAL || $isSlowRun) {
                $eventName = $finalStatus === CronRunResult::STATUS_PARTIAL
                    ? 'cron.run.partial'
                    : 'cron.run.slow';

                $this->logSafely(function () use (
                    $eventName,
                    $utcNow,
                    $finalStatus,
                    $durationMs,
                    $isSlowRun,
                    $budgetExceeded,
                    $hadErrors,
                    $checkedDevices,
                    $markedDown,
                    $remindersSent,
                    $imapStatus,
                    $imapProcessed,
                    $imapDurationMs,
                    $evaluatorDurationMs,
                    $watchdogStatus,
                    $watchdogDurationMs,
                    $digestStatus,
                    $digestSent,
                    $digestDurationMs,
                    $retentionStatus,
                    $prunedTotal,
                    $retentionDurationMs,
                    $updatesStatus,
                    $updatesDurationMs,
                    $cloudBackupStatus,
                    $cloudBackupDurationMs,
                ): void {
                    $this->logger->warning($eventName, [
                        'occurred_at_utc' => $utcNow->format('Y-m-d\TH:i:s\Z'),
                        'status' => $finalStatus,
                        'duration_ms' => $durationMs,
                        'slow_run' => $isSlowRun,
                        'budget_limited' => $budgetExceeded,
                        'had_errors' => $hadErrors,
                        'checked' => $checkedDevices,
                        'down' => $markedDown,
                        'reminders' => $remindersSent,
                        'stages' => [
                            'imap' => [
                                'status' => $imapStatus,
                                'processed' => $imapProcessed,
                                'duration_ms' => $imapDurationMs,
                            ],
                            'evaluator' => [
                                'duration_ms' => $evaluatorDurationMs,
                            ],
                            'watchdog' => [
                                'status' => $watchdogStatus,
                                'duration_ms' => $watchdogDurationMs,
                            ],
                            'digest' => [
                                'status' => $digestStatus,
                                'sent' => $digestSent,
                                'duration_ms' => $digestDurationMs,
                            ],
                            'retention' => [
                                'status' => $retentionStatus,
                                'pruned' => $prunedTotal,
                                'duration_ms' => $retentionDurationMs,
                            ],
                            'updates' => [
                                'status' => $updatesStatus,
                                'duration_ms' => $updatesDurationMs,
                            ],
                            'cloud_backup' => [
                                'status' => $cloudBackupStatus,
                                'duration_ms' => $cloudBackupDurationMs,
                            ],
                        ],
                    ]);
                });
            }
        }

        return $result;
    }

    /**
     * Führt die optionale IMAP-Stufe unter Beachtung von Aktivierung, Intervall und Zeitbudget aus.
     *
     * @return array{0: string, 1: int, 2: bool, 3: bool} [status, processedCount, hadError, budgetExceeded]
     */
    private function runImapStage(DateTimeImmutable $utcNow, float $deadline): array
    {
        if (!$this->settingsService->getBool(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, false)) {
            return ['disabled', 0, false, false];
        }

        if (!$this->isImapPollDue($utcNow)) {
            return ['skipped_interval', 0, false, false];
        }

        $remaining = $this->remainingSeconds($deadline);
        $imapTimeout = min(self::IMAP_STAGE_MAX_SECONDS, (int) floor($remaining));
        if ($imapTimeout < 1) {
            return ['skipped_budget', 0, false, true];
        }

        try {
            $pollResult = $this->imapPollingService->poll($utcNow, null, $imapTimeout);

            if (in_array($pollResult->status, [
                ImapPollResult::STATUS_OK,
                ImapPollResult::STATUS_TIMEOUT,
                ImapPollResult::STATUS_NOT_CONFIGURED,
            ], true)) {
                $this->settingsService->set(
                    SettingsService::KEY_IMAP_LAST_POLL_AT,
                    $utcNow->format('Y-m-d\TH:i:s\Z'),
                );
            }

            $hadError = in_array($pollResult->status, [
                ImapPollResult::STATUS_ERROR,
                ImapPollResult::STATUS_TIMEOUT,
            ], true);

            return [$pollResult->status, $pollResult->processedCount, $hadError, false];
        } catch (Throwable $exception) {
            $this->logStageError('ImapPollingService', $exception);

            return ['error', 0, true, false];
        }
    }

    private function isImapPollDue(DateTimeImmutable $utcNow): bool
    {
        $intervalMinutes = max(
            self::MIN_IMAP_POLL_INTERVAL_MINUTES,
            min(
                self::MAX_IMAP_POLL_INTERVAL_MINUTES,
                $this->settingsService->getInt(
                    SettingsService::KEY_IMAP_POLL_INTERVAL_MINUTES,
                    self::DEFAULT_IMAP_POLL_INTERVAL_MINUTES,
                ),
            ),
        );

        $lastPollRaw = trim($this->settingsService->get(SettingsService::KEY_IMAP_LAST_POLL_AT) ?? '');
        if ($lastPollRaw === '') {
            return true;
        }

        try {
            $lastPollAt = (new DateTimeImmutable($lastPollRaw, new DateTimeZone('UTC')))
                ->setTimezone(new DateTimeZone('UTC'));

            return ($utcNow->getTimestamp() - $lastPollAt->getTimestamp()) >= ($intervalMinutes * 60);
        } catch (Throwable) {
            return true;
        }
    }

    private function extractBearerToken(?string $authorizationHeader): ?string
    {
        if ($authorizationHeader === null) {
            return null;
        }

        $trimmed = trim($authorizationHeader);
        if ($trimmed === '' || preg_match('/^Bearer\s+([^\s]+)$/i', $trimmed, $matches) !== 1) {
            return null;
        }

        $token = $matches[1];
        $length = strlen($token);
        if ($length < 16 || $length > 256 || preg_match('/[\x00-\x1F\x7F]/', $token) === 1) {
            return null;
        }

        return $token;
    }

    private function remainingSeconds(float $deadline): float
    {
        return max(0.0, $deadline - ($this->monotonicClock)());
    }

    private function elapsedMs(float $startedAt): int
    {
        return max(0, (int) round((($this->monotonicClock)() - $startedAt) * 1000.0));
    }

    private function logStageError(string $stageName, Throwable $exception, ?int $stageDurationMs = null): void
    {
        $context = [
            'stage' => $stageName,
            'exception' => $exception::class,
            'exception_message' => LogSanitizer::sanitizeString(
                $exception->getMessage(),
                self::MAX_LOG_MESSAGE_LENGTH,
            ),
        ];

        if ($stageDurationMs !== null) {
            $context['stage_duration_ms'] = $stageDurationMs;
        }

        $this->logSafely(function () use ($stageName, $context): void {
            $this->logger->error(sprintf('Fehler in Cron-Stufe %s.', $stageName), $context);
        });
    }

    /**
     * @param callable(): void $writeLog
     */
    private function logSafely(callable $writeLog): void
    {
        try {
            $writeLog();
        } catch (Throwable) {
            // ASVS V16.5.2: Ein Logger-Ausfall darf weder den Cron-Lauf noch die Lock-Freigabe abbrechen.
        }
    }
}
