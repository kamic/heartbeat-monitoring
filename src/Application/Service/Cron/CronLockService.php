<?php

declare(strict_types=1);

namespace App\Application\Service\Cron;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use InvalidArgumentException;
use JsonException;
use Throwable;

/**
 * Atomarer Datenbank-Mutex & Ausführungs-Statusspeicher (`cron_locks`, ADR-11, T5.5).
 *
 * Verhindert parallele Überlappungen des externen Cron-Endpunkts `POST /cron/run`
 * (OWASP ASVS 5.0.0 V2.3.4) sowohl unter MySQL/MariaDB als auch unter SQLite.
 * Durch eine begrenzte Lock-TTL (Standard 60 s) erholt sich der Mutex auch nach einem
 * unvorhergesehenen PHP-Prozessabbruch automatisch ohne manuellen Eingriff.
 */
final readonly class CronLockService
{
    public const string LOCK_MAIN = 'main_cron';
    public const int DEFAULT_TTL_SECONDS = 60;
    public const int MIN_TTL_SECONDS = 5;
    public const int MAX_TTL_SECONDS = 300;
    public const int DEFAULT_HEALTHY_MAX_AGE_SECONDS = 300;
    private const int MAX_META_JSON_BYTES = 4096;

    public function __construct(
        private Connection $connection,
    ) {
    }

    /**
     * Versucht atomar, den angegebenen DB-Mutex zu erwerben.
     *
     * Gibt `true` zurück, wenn der Lock erworben wurde, und `false`, wenn ein anderer
     * aktiver Lauf den Lock noch hält (`locked_until > now`).
     */
    public function acquire(
        string $lockName = self::LOCK_MAIN,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        ?DateTimeImmutable $now = null,
    ): bool {
        $name = $this->normalizeLockName($lockName);
        $ttl = max(self::MIN_TTL_SECONDS, min(self::MAX_TTL_SECONDS, $ttlSeconds));
        $utcNow = $this->toUtc($now);
        $nowFormatted = $utcNow->format('Y-m-d H:i:s');
        $lockedUntilFormatted = $utcNow->modify('+' . $ttl . ' seconds')->format('Y-m-d H:i:s');

        /** @var bool $acquired */
        $acquired = $this->connection->transactional(function () use (
            $name,
            $nowFormatted,
            $lockedUntilFormatted,
        ): bool {
            // 1. Konditionales atomares UPDATE für bestehende, freie oder abgelaufene Locks
            $updated = $this->connection->executeStatement(
                'UPDATE cron_locks
                 SET locked_until = :lockedUntil
                 WHERE lock_name = :name
                   AND (locked_until IS NULL OR locked_until <= :now)',
                [
                    'lockedUntil' => $lockedUntilFormatted,
                    'name' => $name,
                    'now' => $nowFormatted,
                ],
            );

            if ((int) $updated === 1) {
                return true;
            }

            // 2. Prüfen, ob bereits eine Zeile existiert (= aktiver Lock eines parallelen Laufs)
            $exists = $this->connection->fetchOne(
                'SELECT 1 FROM cron_locks WHERE lock_name = :name',
                ['name' => $name],
            );

            if ($exists !== false) {
                return false;
            }

            // 3. Noch kein Eintrag vorhanden -> atomar anlegen (Race-Condition per PK abgesichert)
            try {
                $this->connection->executeStatement(
                    'INSERT INTO cron_locks (lock_name, locked_until) VALUES (:name, :lockedUntil)',
                    [
                        'name' => $name,
                        'lockedUntil' => $lockedUntilFormatted,
                    ],
                );

                return true;
            } catch (UniqueConstraintViolationException) {
                return false;
            }
        });

        return $acquired;
    }

    /**
     * Gibt den Mutex frei und protokolliert Zeitpunkt, Status, Dauer und kompakte Metadaten.
     *
     * @param array<string, mixed>|null $meta
     */
    public function release(
        string $lockName,
        DateTimeImmutable $ranAt,
        string $status,
        int $durationMs,
        ?array $meta = null,
    ): void {
        $name = $this->normalizeLockName($lockName);
        $utcRanAt = $this->toUtc($ranAt)->format('Y-m-d H:i:s');
        $safeStatus = substr(trim($status) !== '' ? trim($status) : 'unknown', 0, 32);
        $safeDuration = max(0, $durationMs);
        $metaJson = $this->encodeMeta($meta);

        $updated = $this->connection->executeStatement(
            'UPDATE cron_locks
             SET locked_until = NULL,
                 last_run_at = :ranAt,
                 last_status = :status,
                 last_duration_ms = :durationMs,
                 meta_json = :metaJson
             WHERE lock_name = :name',
            [
                'ranAt' => $utcRanAt,
                'status' => $safeStatus,
                'durationMs' => $safeDuration,
                'metaJson' => $metaJson,
                'name' => $name,
            ],
        );

        if ((int) $updated === 0) {
            $this->connection->executeStatement(
                'INSERT INTO cron_locks (lock_name, locked_until, last_run_at, last_status, last_duration_ms, meta_json)
                 VALUES (:name, NULL, :ranAt, :status, :durationMs, :metaJson)',
                [
                    'name' => $name,
                    'ranAt' => $utcRanAt,
                    'status' => $safeStatus,
                    'durationMs' => $safeDuration,
                    'metaJson' => $metaJson,
                ],
            );
        }
    }

    /**
     * Liest den aktuellen Zustand des Cron-Locks für den Dashboard-Statusindikator (T6.2).
     */
    public function getStatus(
        string $lockName = self::LOCK_MAIN,
        ?DateTimeImmutable $now = null,
        int $healthyMaxAgeSeconds = self::DEFAULT_HEALTHY_MAX_AGE_SECONDS,
    ): CronLockStatus {
        $name = $this->normalizeLockName($lockName);
        $utcNow = $this->toUtc($now);
        $maxAge = max(60, $healthyMaxAgeSeconds);

        $row = $this->connection->fetchAssociative(
            'SELECT lock_name, locked_until, last_run_at, last_status, last_duration_ms, meta_json
             FROM cron_locks
             WHERE lock_name = :name',
            ['name' => $name],
        );

        if ($row === false) {
            return new CronLockStatus(
                lockName: $name,
                isCurrentlyLocked: false,
                lockedUntil: null,
                lastRunAt: null,
                lastStatus: null,
                lastDurationMs: null,
                meta: [],
                isHealthy: false,
            );
        }

        $lockedUntil = $this->parseDateTime($row['locked_until'] ?? null);
        $lastRunAt = $this->parseDateTime($row['last_run_at'] ?? null);
        $lastStatus = is_string($row['last_status'] ?? null) ? $row['last_status'] : null;
        $lastDurationMs = isset($row['last_duration_ms']) && is_numeric($row['last_duration_ms'])
            ? (int) $row['last_duration_ms']
            : null;

        $meta = $this->decodeMeta(is_string($row['meta_json'] ?? null) ? $row['meta_json'] : null);
        $isCurrentlyLocked = $lockedUntil !== null && $lockedUntil > $utcNow;
        $isHealthy = $lastRunAt !== null
            && ($utcNow->getTimestamp() - $lastRunAt->getTimestamp()) <= $maxAge
            && $lastStatus !== 'error';

        return new CronLockStatus(
            lockName: $name,
            isCurrentlyLocked: $isCurrentlyLocked,
            lockedUntil: $lockedUntil,
            lastRunAt: $lastRunAt,
            lastStatus: $lastStatus,
            lastDurationMs: $lastDurationMs,
            meta: $meta,
            isHealthy: $isHealthy,
        );
    }

    private function normalizeLockName(string $lockName): string
    {
        $trimmed = trim($lockName);
        if ($trimmed === '' || strlen($trimmed) > 64 || preg_match('/^[a-zA-Z0-9._-]+$/', $trimmed) !== 1) {
            throw new InvalidArgumentException('Ungültiger Cron-Lock-Name.');
        }

        return $trimmed;
    }

    private function toUtc(?DateTimeImmutable $dateTime): DateTimeImmutable
    {
        return ($dateTime ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }

    private function parseDateTime(mixed $raw): ?DateTimeImmutable
    {
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            return (new DateTimeImmutable($raw, new DateTimeZone('UTC')))
                ->setTimezone(new DateTimeZone('UTC'));
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * @param array<string, mixed>|null $meta
     */
    private function encodeMeta(?array $meta): ?string
    {
        if ($meta === null || $meta === []) {
            return null;
        }

        try {
            $encoded = json_encode($meta, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            return null;
        }

        if (strlen($encoded) <= self::MAX_META_JSON_BYTES) {
            return $encoded;
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeMeta(?string $raw): array
    {
        if ($raw === null || trim($raw) === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $result = [];
        foreach ($decoded as $key => $value) {
            if (is_string($key)) {
                $result[$key] = $value;
            }
        }

        return $result;
    }
}
