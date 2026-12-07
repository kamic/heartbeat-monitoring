<?php

declare(strict_types=1);

namespace App\Application\Service;

use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use InvalidArgumentException;

/**
 * Datenbankgestützter Rate-Limiter mit festen Zeitfenstern und exponentiellem Backoff (`rate_limits`).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V2.4.1: Anti-Automation für Login, MFA, Ping-Endpunkte und sensible Aktionen
 * - V6.1.1: Brute-Force-Schutz mit automatischer Entsperrung (kein bösartiger Dauer-Lockout)
 * - V2.3.3: Transaktionale Bucket-Aktualisierungen
 */
final readonly class RateLimiterService
{
    /**
     * Standard-Backoff-Staffelung (Sekunden) gemäß ASVS-Compliance-Doku Abschnitt 2.2.
     *
     * @var non-empty-list<int>
     */
    public const array DEFAULT_LOGIN_BACKOFF_SECONDS = [15, 60, 300, 900];

    public function __construct(
        private Connection $connection,
    ) {
    }

    /**
     * Prüft schreibfrei, ob ein Bucket aktuell gesperrt ist (z. B. vor Passwortprüfung).
     */
    public function check(string $bucketKey, ?DateTimeImmutable $now = null): RateLimitResult
    {
        $key = $this->normalizeBucketKey($bucketKey);
        $utcNow = $this->toUtc($now);

        $row = $this->fetchBucket($key);
        if ($row === null) {
            return new RateLimitResult(true, 0, null, 0, null);
        }

        if ($row['locked_until'] !== null && $row['locked_until'] > $utcNow) {
            $retryAfter = max(1, $row['locked_until']->getTimestamp() - $utcNow->getTimestamp());

            return new RateLimitResult(false, $row['attempts'], 0, $retryAfter, $row['locked_until']);
        }

        return new RateLimitResult(true, $row['attempts'], null, 0, null);
    }

    /**
     * Verbraucht eine Einheit in einem Zeitfenster-Bucket (z. B. 30 Pings/Min oder 15 Login-Versuche/15 Min/IP).
     */
    public function consume(
        string $bucketKey,
        int $maxAttempts,
        int $windowSeconds,
        ?int $lockSeconds = null,
        ?DateTimeImmutable $now = null,
    ): RateLimitResult {
        if ($maxAttempts < 1 || $windowSeconds < 1) {
            throw new InvalidArgumentException('maxAttempts und windowSeconds müssen >= 1 sein.');
        }

        if ($lockSeconds !== null && $lockSeconds < 1) {
            throw new InvalidArgumentException('lockSeconds muss >= 1 sein.');
        }

        $key = $this->normalizeBucketKey($bucketKey);
        $utcNow = $this->toUtc($now);

        /** @var RateLimitResult $result */
        $result = $this->connection->transactional(function () use (
            $key,
            $maxAttempts,
            $windowSeconds,
            $lockSeconds,
            $utcNow,
        ): RateLimitResult {
            $row = $this->fetchBucket($key);

            if ($row !== null && $row['locked_until'] !== null && $row['locked_until'] > $utcNow) {
                $retryAfter = max(1, $row['locked_until']->getTimestamp() - $utcNow->getTimestamp());

                return new RateLimitResult(false, $row['attempts'], 0, $retryAfter, $row['locked_until']);
            }

            $windowExpired = $row === null
                || ($row['window_start']->getTimestamp() + $windowSeconds) <= $utcNow->getTimestamp()
                || ($row['locked_until'] !== null && $row['locked_until'] <= $utcNow);

            if ($windowExpired) {
                $this->upsertBucket($key, 1, $utcNow, null, $row !== null);

                return new RateLimitResult(true, 1, max(0, $maxAttempts - 1), 0, null);
            }

            $newAttempts = $row['attempts'] + 1;
            if ($newAttempts > $maxAttempts) {
                $remainingWindow = max(1, ($row['window_start']->getTimestamp() + $windowSeconds) - $utcNow->getTimestamp());
                $lockDuration = $lockSeconds ?? $remainingWindow;
                $lockedUntil = $utcNow->modify('+' . $lockDuration . ' seconds');

                $this->upsertBucket($key, $newAttempts, $row['window_start'], $lockedUntil, true);

                return new RateLimitResult(false, $newAttempts, 0, $lockDuration, $lockedUntil);
            }

            $this->upsertBucket($key, $newAttempts, $row['window_start'], null, true);

            return new RateLimitResult(true, $newAttempts, max(0, $maxAttempts - $newAttempts), 0, null);
        });

        return $result;
    }

    /**
     * Erfasst einen Fehlversuch mit progressivem Backoff (z. B. 15 s → 60 s → 300 s → 900 s ab 5 Fehlversuchen).
     *
     * Die Sperre läuft stets automatisch ab (`V6.1.1`), sodass Angreifer kein Konto dauerhaft aussperren können.
     *
     * @param non-empty-list<int> $backoffScheduleSeconds
     */
    public function recordFailure(
        string $bucketKey,
        int $threshold = 5,
        int $windowSeconds = 900,
        array $backoffScheduleSeconds = self::DEFAULT_LOGIN_BACKOFF_SECONDS,
        ?DateTimeImmutable $now = null,
    ): RateLimitResult {
        if ($threshold < 1 || $windowSeconds < 1) {
            throw new InvalidArgumentException('threshold und windowSeconds müssen >= 1 sein.');
        }

        $key = $this->normalizeBucketKey($bucketKey);
        $utcNow = $this->toUtc($now);

        /** @var RateLimitResult $result */
        $result = $this->connection->transactional(function () use (
            $key,
            $threshold,
            $windowSeconds,
            $backoffScheduleSeconds,
            $utcNow,
        ): RateLimitResult {
            $row = $this->fetchBucket($key);

            $lastRelevantTimestamp = $row !== null
                ? max($row['window_start']->getTimestamp(), $row['locked_until']?->getTimestamp() ?? 0)
                : 0;

            $isExpiredWindow = $row === null
                || (
                    ($lastRelevantTimestamp + $windowSeconds) <= $utcNow->getTimestamp()
                    && ($row['locked_until'] === null || $row['locked_until'] <= $utcNow)
                );

            if ($isExpiredWindow) {
                $attempts = 1;
                $windowStart = $utcNow;
            } else {
                $attempts = $row['attempts'] + 1;
                $windowStart = $row['window_start'];
            }

            if ($attempts >= $threshold) {
                $stepIndex = min($attempts - $threshold, count($backoffScheduleSeconds) - 1);
                $lockDuration = max(1, $backoffScheduleSeconds[$stepIndex]);
                $lockedUntil = $utcNow->modify('+' . $lockDuration . ' seconds');

                // Fenster ab letztem Backoff-Treffer aktualisieren, damit Eskalationsstufen
                // bei fortgesetztem Brute-Force erhalten bleiben.
                $this->upsertBucket($key, $attempts, $utcNow, $lockedUntil, $row !== null);

                return new RateLimitResult(false, $attempts, 0, $lockDuration, $lockedUntil);
            }

            $this->upsertBucket($key, $attempts, $windowStart, null, $row !== null);

            return new RateLimitResult(true, $attempts, max(0, $threshold - $attempts), 0, null);
        });

        return $result;
    }

    /**
     * Setzt einen Bucket zurück (z. B. nach erfolgreichem Login).
     */
    public function reset(string $bucketKey): void
    {
        $key = $this->normalizeBucketKey($bucketKey);
        $this->connection->delete('rate_limits', ['bucket_key' => $key]);
    }

    /**
     * Entfernt abgelaufene, nicht mehr gesperrte Rate-Limit-Buckets (Retention/Hygiene).
     */
    public function pruneExpired(int $maxWindowAgeSeconds = 86400, ?DateTimeImmutable $now = null): int
    {
        if ($maxWindowAgeSeconds < 1) {
            throw new InvalidArgumentException('maxWindowAgeSeconds muss >= 1 sein.');
        }

        $utcNow = $this->toUtc($now);
        $cutoff = $utcNow->modify('-' . $maxWindowAgeSeconds . ' seconds')->format('Y-m-d H:i:s');
        $nowFormatted = $utcNow->format('Y-m-d H:i:s');

        return (int) $this->connection->executeStatement(
            'DELETE FROM rate_limits WHERE window_start < :cutoff AND (locked_until IS NULL OR locked_until <= :now)',
            [
                'cutoff' => $cutoff,
                'now' => $nowFormatted,
            ],
        );
    }

    /**
     * @return array{attempts: int, window_start: DateTimeImmutable, locked_until: DateTimeImmutable|null}|null
     */
    private function fetchBucket(string $bucketKey): ?array
    {
        $row = $this->connection->fetchAssociative(
            'SELECT attempts, window_start, locked_until FROM rate_limits WHERE bucket_key = :key',
            ['key' => $bucketKey],
        );

        if ($row === false) {
            return null;
        }

        $utc = new DateTimeZone('UTC');
        $windowStartRaw = is_string($row['window_start']) ? $row['window_start'] : '';
        $lockedUntilRaw = is_string($row['locked_until']) ? $row['locked_until'] : null;

        return [
            'attempts' => is_numeric($row['attempts']) ? (int) $row['attempts'] : 0,
            'window_start' => new DateTimeImmutable($windowStartRaw, $utc),
            'locked_until' => $lockedUntilRaw !== null && $lockedUntilRaw !== ''
                ? new DateTimeImmutable($lockedUntilRaw, $utc)
                : null,
        ];
    }

    private function upsertBucket(
        string $bucketKey,
        int $attempts,
        DateTimeImmutable $windowStart,
        ?DateTimeImmutable $lockedUntil,
        bool $exists,
    ): void {
        $data = [
            'attempts' => $attempts,
            'window_start' => $windowStart->format('Y-m-d H:i:s'),
            'locked_until' => $lockedUntil?->format('Y-m-d H:i:s'),
        ];

        if ($exists) {
            $this->connection->update('rate_limits', $data, ['bucket_key' => $bucketKey]);
        } else {
            $this->connection->insert('rate_limits', array_merge(['bucket_key' => $bucketKey], $data));
        }
    }

    private function normalizeBucketKey(string $bucketKey): string
    {
        $trimmed = trim($bucketKey);
        if ($trimmed === '' || strlen($trimmed) > 128) {
            throw new InvalidArgumentException('Rate-Limit-Bucket-Key muss zwischen 1 und 128 Zeichen lang sein.');
        }

        return $trimmed;
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
