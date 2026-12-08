<?php

declare(strict_types=1);

namespace App\Application\Service\Schedule;

use App\Domain\Entity\Device;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\SimpleIntervalUnit;
use Cron\CronExpression;
use Cron\HoursField;
use DateTime;
use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use Throwable;

/**
 * Zeitplan- & Cron-Service (T3.2).
 *
 * Umgesetzte Anforderungen (OWASP ASVS 5.0.0 V2.2.1, V2.2.3, V16.2.2):
 * - Einfaches Intervall (Minuten, Stunden, Tage, Wochen; 60 s – 365 Tage)
 * - 5-teilige Cron-Expressions inkl. `@`-Aliase und IANA-Zeitzonen (inkl. Sommer-/Winterzeit)
 * - Deterministische Berechnung von `next_expected_at` und `next_due_at` (+ Grace Time) in UTC
 * - Deutscher Cron-Expression-Übersetzer & Cheatsheet-Struktur für das Web-UI
 */
final readonly class ScheduleService
{
    public const int MIN_INTERVAL_SECONDS = 60;          // 1 Minute
    public const int MAX_INTERVAL_SECONDS = 31536000;    // 365 Tage
    public const int MIN_GRACE_SECONDS = 0;
    public const int MAX_GRACE_SECONDS = 2592000;        // 30 Tage
    public const int MAX_CRON_LENGTH = 100;
    public const string DEFAULT_TIMEZONE = 'Europe/Vienna';

    public function __construct(
        private CronGermanTranslator $translator = new CronGermanTranslator(),
    ) {
    }

    /**
     * Rechnet einen einfachen Intervallwert inkl. Einheit in Sekunden um und validiert die Grenzen.
     */
    public function intervalToSeconds(int $value, SimpleIntervalUnit $unit): int
    {
        if ($value < 1) {
            throw new ScheduleValidationException(['Der Intervallwert muss mindestens 1 betragen.']);
        }

        $seconds = $value * $unit->secondsPerUnit();
        $this->validateIntervalSeconds($seconds);

        return $seconds;
    }

    /**
     * Validiert ein einfaches Intervall in Sekunden (60 s .. 365 Tage).
     */
    public function validateIntervalSeconds(int $intervalSeconds): void
    {
        if ($intervalSeconds < self::MIN_INTERVAL_SECONDS || $intervalSeconds > self::MAX_INTERVAL_SECONDS) {
            throw new ScheduleValidationException([
                sprintf(
                    'Das Intervall muss zwischen %d Sekunden (1 Minute) und %d Sekunden (365 Tage) liegen.',
                    self::MIN_INTERVAL_SECONDS,
                    self::MAX_INTERVAL_SECONDS,
                ),
            ]);
        }
    }

    /**
     * Validiert die Grace Time in Sekunden (0 s .. 30 Tage).
     */
    public function validateGraceSeconds(int $graceSeconds): void
    {
        if ($graceSeconds < self::MIN_GRACE_SECONDS || $graceSeconds > self::MAX_GRACE_SECONDS) {
            throw new ScheduleValidationException([
                sprintf(
                    'Die Grace Time muss zwischen %d Sekunden und %d Sekunden (30 Tage) liegen.',
                    self::MIN_GRACE_SECONDS,
                    self::MAX_GRACE_SECONDS,
                ),
            ]);
        }
    }

    /**
     * Validiert eine IANA-Zeitzone und gibt die bereinigte Bezeichnung zurück.
     */
    public function validateTimezone(string $timezone): string
    {
        $clean = trim($timezone);
        if ($clean === '' || !in_array($clean, DateTimeZone::listIdentifiers(), true)) {
            throw new ScheduleValidationException(['Ungültige IANA-Zeitzone angegeben.']);
        }

        return $clean;
    }

    /**
     * Validiert und normalisiert einen 5-teiligen Cron-Ausdruck (oder Standard-`@`-Alias) inkl. Zeitzone.
     */
    public function validateCronExpression(string $expression, string $timezone = self::DEFAULT_TIMEZONE): string
    {
        $errors = [];

        $cleanTz = trim($timezone);
        if ($cleanTz === '' || !in_array($cleanTz, DateTimeZone::listIdentifiers(), true)) {
            $errors[] = 'Ungültige IANA-Zeitzone angegeben.';
        }

        $trimmed = trim($expression);
        if ($trimmed === '') {
            $errors[] = 'Bitte einen Cron-Ausdruck angeben.';
        } elseif (strlen($trimmed) > self::MAX_CRON_LENGTH) {
            $errors[] = sprintf('Der Cron-Ausdruck darf maximal %d Zeichen lang sein.', self::MAX_CRON_LENGTH);
        } elseif (preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            $errors[] = 'Der Cron-Ausdruck darf keine Steuerzeichen enthalten.';
        }

        $normalized = $trimmed;
        if ($errors === []) {
            $lower = strtolower($trimmed);
            if (isset(CronExpression::MAPPINGS[$lower])) {
                $normalized = $lower;
            } else {
                $collapsed = preg_replace('/\s+/', ' ', $trimmed);
                $normalized = is_string($collapsed) ? $collapsed : $trimmed;
                $parts = explode(' ', $normalized);
                if (count($parts) !== 5) {
                    $errors[] = 'Cron-Ausdrücke müssen aus genau 5 Feldern bestehen (Minute Stunde Tag Monat Wochentag).';
                }
            }
        }

        if ($errors === [] && !CronExpression::isValidExpression($normalized)) {
            $errors[] = 'Ungültige Cron-Syntax. Bitte die 5 Felder (Minute Stunde Tag Monat Wochentag) prüfen.';
        }

        // Prüfen, ob tatsächlich ein zukünftiger Ausführungszeitpunkt existiert (fängt z. B. "0 0 31 2 *" ab).
        if ($errors === []) {
            try {
                $cron = new CronExpression($normalized);
                $probe = new DateTimeImmutable('now', new DateTimeZone($cleanTz));
                $cron->getNextRunDate($probe, 0, false, $cleanTz);
            } catch (Throwable) {
                $errors[] = 'Für diesen Cron-Ausdruck existiert kein gültiger zukünftiger Ausführungszeitpunkt.';
            }
        }

        if ($errors !== []) {
            throw new ScheduleValidationException($errors);
        }

        return $normalized;
    }

    /**
     * Validiert eine vollständige Zeitplan-Konfiguration (einfaches Intervall oder Cron + Grace Time).
     */
    public function validateSchedule(
        ScheduleType $type,
        ?int $intervalSeconds,
        ?string $cronExpression,
        string $cronTimezone,
        int $graceSeconds,
    ): void {
        $errors = [];

        try {
            $this->validateGraceSeconds($graceSeconds);
        } catch (ScheduleValidationException $e) {
            array_push($errors, ...$e->getErrors());
        }

        if ($type === ScheduleType::Simple) {
            if ($intervalSeconds === null) {
                $errors[] = 'Für ein einfaches Intervall muss ein Intervall in Sekunden angegeben werden.';
            } else {
                try {
                    $this->validateIntervalSeconds($intervalSeconds);
                } catch (ScheduleValidationException $e) {
                    array_push($errors, ...$e->getErrors());
                }
            }
        } else {
            try {
                $this->validateCronExpression($cronExpression ?? '', $cronTimezone);
            } catch (ScheduleValidationException $e) {
                array_push($errors, ...$e->getErrors());
            }
        }

        if ($errors !== []) {
            throw new ScheduleValidationException($errors);
        }
    }

    /**
     * Berechnet den nächsten erwarteten Ping-Zeitpunkt (ohne Grace Time) strikt in UTC (ASVS V16.2.2).
     */
    public function calculateNextExpectedAt(
        ScheduleType $type,
        ?int $intervalSeconds,
        ?string $cronExpression,
        string $cronTimezone,
        DateTimeImmutable $referenceTime,
    ): DateTimeImmutable {
        $utcRef = $referenceTime->setTimezone(new DateTimeZone('UTC'));

        if ($type === ScheduleType::Simple) {
            if ($intervalSeconds === null) {
                throw new ScheduleValidationException(['Fehlendes Intervall für einfachen Zeitplan.']);
            }
            $this->validateIntervalSeconds($intervalSeconds);

            return $utcRef->modify(sprintf('+%d seconds', $intervalSeconds));
        }

        $normalizedExpr = $this->validateCronExpression($cronExpression ?? '', $cronTimezone);
        $cleanTz = $this->validateTimezone($cronTimezone);
        $localTz = new DateTimeZone($cleanTz);
        $localRef = $utcRef->setTimezone($localTz);

        $cron = new CronExpression($normalizedExpr);
        $nextLocal = $this->nextCronRunLocal($cron, $localRef, $cleanTz);

        return DateTimeImmutable::createFromMutable($nextLocal)->setTimezone(new DateTimeZone('UTC'));
    }

    /**
     * Berechnet `next_due_at` (= nächster erwarteter Zeitpunkt + Grace Time) strikt in UTC.
     */
    public function calculateNextDueAt(
        ScheduleType $type,
        ?int $intervalSeconds,
        ?string $cronExpression,
        string $cronTimezone,
        int $graceSeconds,
        DateTimeImmutable $referenceTime,
    ): DateTimeImmutable {
        $this->validateGraceSeconds($graceSeconds);
        $expectedAt = $this->calculateNextExpectedAt(
            $type,
            $intervalSeconds,
            $cronExpression,
            $cronTimezone,
            $referenceTime,
        );

        return $graceSeconds > 0
            ? $expectedAt->modify(sprintf('+%d seconds', $graceSeconds))
            : $expectedAt;
    }

    /**
     * Komfort-Methode: Berechnet `next_due_at` direkt für ein `Device`-Entity.
     */
    public function calculateNextDueAtForDevice(Device $device, DateTimeImmutable $referenceTime): DateTimeImmutable
    {
        return $this->calculateNextDueAt(
            type: $device->getScheduleType(),
            intervalSeconds: $device->getIntervalSeconds(),
            cronExpression: $device->getCronExpression(),
            cronTimezone: $device->getCronTimezone(),
            graceSeconds: $device->getGraceSeconds(),
            referenceTime: $referenceTime,
        );
    }

    /**
     * Liefert die nächsten `$count` Ausführungszeitpunkte eines Cron-Ausdrucks in UTC (z. B. für die UI-Vorschau).
     *
     * @return list<DateTimeImmutable>
     */
    public function getUpcomingCronRuns(
        string $cronExpression,
        string $timezone = self::DEFAULT_TIMEZONE,
        int $count = 5,
        ?DateTimeImmutable $from = null,
    ): array {
        $normalized = $this->validateCronExpression($cronExpression, $timezone);
        $cleanTz = $this->validateTimezone($timezone);
        $safeCount = max(1, min(20, $count));

        $utcFrom = ($from ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $localFrom = $utcFrom->setTimezone(new DateTimeZone($cleanTz));

        $cron = new CronExpression($normalized);
        $cursor = $localFrom;
        $result = [];

        for ($i = 0; $i < $safeCount; $i++) {
            $nextLocal = $this->nextCronRunLocal($cron, $cursor, $cleanTz);
            $nextImmutable = DateTimeImmutable::createFromMutable($nextLocal);
            $result[] = $nextImmutable->setTimezone(new DateTimeZone('UTC'));
            $cursor = $nextImmutable;
        }

        return $result;
    }

    /**
     * Übersetzt einen validierten Cron-Ausdruck in verständliches Deutsch.
     */
    public function describeCronGerman(string $cronExpression, string $timezone = self::DEFAULT_TIMEZONE): string
    {
        $normalized = $this->validateCronExpression($cronExpression, $timezone);

        return $this->translator->translate($normalized);
    }

    /**
     * Formatiert ein einfaches Intervall (in Sekunden) in verständliches Deutsch.
     */
    public function describeSimpleIntervalGerman(int $intervalSeconds): string
    {
        $this->validateIntervalSeconds($intervalSeconds);

        if ($intervalSeconds % 604800 === 0) {
            $weeks = intdiv($intervalSeconds, 604800);

            return $weeks === 1 ? 'Jede Woche' : sprintf('Alle %d Wochen', $weeks);
        }

        if ($intervalSeconds % 86400 === 0) {
            $days = intdiv($intervalSeconds, 86400);

            return $days === 1 ? 'Jeden Tag' : sprintf('Alle %d Tage', $days);
        }

        if ($intervalSeconds % 3600 === 0) {
            $hours = intdiv($intervalSeconds, 3600);

            return $hours === 1 ? 'Jede Stunde' : sprintf('Alle %d Stunden', $hours);
        }

        if ($intervalSeconds % 60 === 0) {
            $minutes = intdiv($intervalSeconds, 60);

            return $minutes === 1 ? 'Jede Minute' : sprintf('Alle %d Minuten', $minutes);
        }

        return sprintf('Alle %d Sekunden', $intervalSeconds);
    }

    /**
     * Liefert die strukturierte deutsche Cron-Cheatsheet-Referenz für das Web-UI (T6.4).
     *
     * @return array{
     *     fields: list<array{position: int, name: string, range: string, special: string}>,
     *     operators: list<array{symbol: string, meaning: string, example: string}>,
     *     examples: list<array{expression: string, description: string}>
     * }
     */
    public function getCronCheatsheet(): array
    {
        return $this->translator->getCheatsheet();
    }

    /**
     * Ermittelt den nächsten Cron-Lauf in Ortszeit und korrigiert den Fall-Back-DST-Quirk
     * von `dragonmantank/cron-expression` (bei Winterzeit-Umstellung 03:00 CEST → 02:00 CET
     * wird 02:00 CET nicht fälschlich als Treffer für Stunde 3 gewertet).
     */
    private function nextCronRunLocal(CronExpression $cron, DateTimeImmutable $localRef, string $timezone): DateTime
    {
        $nextLocal = $cron->getNextRunDate($localRef, 0, false, $timezone);

        if ($this->isSpuriousFallBackHourMatch($cron, $nextLocal)) {
            $nextLocal = $cron->getNextRunDate($nextLocal, 0, false, $timezone);
        }

        return $nextLocal;
    }

    private function isSpuriousFallBackHourMatch(CronExpression $cron, DateTimeInterface $candidate): bool
    {
        $hourExpr = $cron->getExpression(CronExpression::HOUR);
        if ($hourExpr === null || $hourExpr === '*') {
            return false;
        }

        $actualHour = (int) $candidate->format('H');
        $hoursField = new HoursField();
        foreach (explode(',', $hourExpr) as $part) {
            if ($hoursField->isSatisfied($actualHour, trim($part))) {
                return false;
            }
        }

        // Prüfen, ob an dieser Stelle eine Winterzeit-Umstellung (negativer Offset-Sprung) stattfindet
        $tz = $candidate->getTimezone();
        $ts = $candidate->getTimestamp();
        $beforeOffset = (new DateTimeImmutable('@' . ($ts - 3600)))->setTimezone($tz)->getOffset();
        $afterOffset = (new DateTimeImmutable('@' . ($ts + 3600)))->setTimezone($tz)->getOffset();

        return ($afterOffset - $beforeOffset) < 0;
    }
}
