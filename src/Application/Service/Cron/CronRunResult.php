<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

/**
 * Kompaktes, unveränderliches Ergebnis eines `/cron/run`-Durchlaufs (T5.5).
 *
 * `toCompactPayload()` liefert eine garantiert kleine JSON-Struktur (< 1 KB),
 * frei von internen Pfaden, Gerätenamen oder Geheimnissen (ASVS V13.4.5, V15.1.3).
 */
final readonly class CronRunResult
{
    public const string STATUS_OK = 'ok';
    public const string STATUS_PARTIAL = 'partial';
    public const string STATUS_SKIPPED_LOCKED = 'skipped_locked';

    public function __construct(
        public string $status,
        public int $durationMs = 0,
        public int $checkedDevices = 0,
        public int $markedDown = 0,
        public int $remindersSent = 0,
        public string $imapStatus = 'disabled',
        public int $imapProcessed = 0,
        public string $watchdogStatus = 'disabled',
        public string $digestStatus = 'disabled',
        public int $digestSent = 0,
        public string $retentionStatus = 'skipped',
        public int $prunedTotal = 0,
        public string $updatesStatus = 'disabled',
        public string $cloudBackupStatus = 'disabled',
        public bool $budgetExceeded = false,
    ) {
    }

    public static function skippedLocked(int $durationMs = 0): self
    {
        return new self(
            status: self::STATUS_SKIPPED_LOCKED,
            durationMs: max(0, $durationMs),
            imapStatus: 'skipped',
            watchdogStatus: 'skipped',
            digestStatus: 'skipped',
            retentionStatus: 'skipped',
            updatesStatus: 'skipped',
            cloudBackupStatus: 'skipped',
        );
    }

    public function isLockedSkip(): bool
    {
        return $this->status === self::STATUS_SKIPPED_LOCKED;
    }

    /**
     * Erzeugt die kompakte JSON-Nutzlast für `POST /cron/run` (strikt < 1 KB).
     *
     * @return array<string, bool|int|string>
     */
    public function toCompactPayload(): array
    {
        if ($this->status === self::STATUS_SKIPPED_LOCKED) {
            return [
                'ok' => true,
                'status' => self::STATUS_SKIPPED_LOCKED,
                'duration_ms' => max(0, $this->durationMs),
            ];
        }

        return [
            'ok' => true,
            'status' => $this->status,
            'duration_ms' => max(0, $this->durationMs),
            'checked' => $this->checkedDevices,
            'down' => $this->markedDown,
            'reminders' => $this->remindersSent,
            'imap' => $this->imapStatus,
            'imap_processed' => $this->imapProcessed,
            'watchdog' => $this->watchdogStatus,
            'digest' => $this->digestStatus,
            'digest_sent' => $this->digestSent,
            'retention' => $this->retentionStatus,
            'pruned' => $this->prunedTotal,
            'updates' => $this->updatesStatus,
            'cloud_backup' => $this->cloudBackupStatus,
            'budget_limited' => $this->budgetExceeded,
        ];
    }
}
