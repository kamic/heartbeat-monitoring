<?php

declare(strict_types=1);

namespace App\Tests\Unit\Schedule;

use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\Schedule\ScheduleValidationException;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\SimpleIntervalUnit;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Unit-Tests für T3.2 (`ScheduleService` & `CronGermanTranslator`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.2.1, V2.2.3 & V16.2.2:
 * - Einfache Intervalle (Minuten/Stunden/Tage/Wochen) & Grace-Time-Grenzen
 * - Deterministische UTC-Berechnung von `next_expected_at` & `next_due_at`
 * - Exakte Sommer-/Winterzeit-Übergänge (`Europe/Vienna` CET <-> CEST)
 * - Ablehnung ungültiger & unmöglicher Cron-Ausdrücke
 * - Deutsche Übersetzung für Standard- und Spezial-Cron-Ausdrücke + Cheatsheet
 */
final class ScheduleServiceTest extends TestCase
{
    private ScheduleService $service;

    protected function setUp(): void
    {
        $this->service = new ScheduleService();
    }

    public function testSimpleIntervalsValidationCalculationAndGermanFormatting(): void
    {
        self::assertSame(300, $this->service->intervalToSeconds(5, SimpleIntervalUnit::Minutes));
        self::assertSame(7200, $this->service->intervalToSeconds(2, SimpleIntervalUnit::Hours));
        self::assertSame(172800, $this->service->intervalToSeconds(2, SimpleIntervalUnit::Days));
        self::assertSame(604800, $this->service->intervalToSeconds(1, SimpleIntervalUnit::Weeks));

        self::assertSame('Jede Minute', $this->service->describeSimpleIntervalGerman(60));
        self::assertSame('Alle 15 Minuten', $this->service->describeSimpleIntervalGerman(900));
        self::assertSame('Jede Stunde', $this->service->describeSimpleIntervalGerman(3600));
        self::assertSame('Alle 6 Stunden', $this->service->describeSimpleIntervalGerman(21600));
        self::assertSame('Jeden Tag', $this->service->describeSimpleIntervalGerman(86400));
        self::assertSame('Alle 3 Tage', $this->service->describeSimpleIntervalGerman(259200));
        self::assertSame('Jede Woche', $this->service->describeSimpleIntervalGerman(604800));
        self::assertSame('Alle 2 Wochen', $this->service->describeSimpleIntervalGerman(1209600));

        // Grenzen prüfen (ASVS V2.2.3)
        foreach ([0, -10, 59, ScheduleService::MAX_INTERVAL_SECONDS + 1] as $invalidInterval) {
            try {
                $this->service->validateIntervalSeconds($invalidInterval);
                self::fail(sprintf('Intervall %d hätte abgelehnt werden müssen.', $invalidInterval));
            } catch (ScheduleValidationException) {
                // Erwartet
            }
        }

        foreach ([-1, ScheduleService::MAX_GRACE_SECONDS + 1] as $invalidGrace) {
            try {
                $this->service->validateGraceSeconds($invalidGrace);
                self::fail(sprintf('Grace Time %d hätte abgelehnt werden müssen.', $invalidGrace));
            } catch (ScheduleValidationException) {
                // Erwartet
            }
        }

        // Einfache Berechnung + Grace Time auf Device-Entity, Ergebnis strikt in UTC
        $refVienna = new DateTimeImmutable('2026-12-08 11:00:00', new DateTimeZone('Europe/Vienna')); // = 10:00:00 UTC
        $location = new Location('Wien', 'abcdefghijklmnopqrstuv', $refVienna);
        $device = new Device($location, 'NAS', 'nas', '11111111-1111-4111-8111-111111111111', 'tok_123456789012345678', $refVienna);
        $device->configureSimpleSchedule(3600, 300, $refVienna);

        $due = $this->service->calculateNextDueAtForDevice($device, $refVienna);
        self::assertSame('UTC', $due->getTimezone()->getName());
        self::assertSame('2026-12-08T11:05:00Z', $due->format('Y-m-d\TH:i:s\Z'));
    }

    public function testCronDstTransitionsSpringForwardAndFallBackInEuropeVienna(): void
    {
        // 1. Sommerzeit-Umstellung 2026 in Europe/Vienna: Sonntag, 29.03.2026 02:00 CET -> 03:00 CEST
        // Samstag 28.03.2026 03:00 CET = 02:00 UTC
        $beforeSpring = new DateTimeImmutable('2026-03-28 02:00:00', new DateTimeZone('UTC'));
        $nextExpectedSpring = $this->service->calculateNextExpectedAt(
            ScheduleType::Cron,
            null,
            '0 3 * * *',
            'Europe/Vienna',
            $beforeSpring,
        );
        // Sonntag 29.03.2026 03:00 CEST = 01:00 UTC (23 reale Stunden später!)
        self::assertSame('UTC', $nextExpectedSpring->getTimezone()->getName());
        self::assertSame('2026-03-29T01:00:00Z', $nextExpectedSpring->format('Y-m-d\TH:i:s\Z'));

        $nextDueSpring = $this->service->calculateNextDueAt(
            ScheduleType::Cron,
            null,
            '0 3 * * *',
            'Europe/Vienna',
            300,
            $beforeSpring,
        );
        self::assertSame('2026-03-29T01:05:00Z', $nextDueSpring->format('Y-m-d\TH:i:s\Z'));

        // 2. Winterzeit-Umstellung 2026 in Europe/Vienna: Sonntag, 25.10.2026 03:00 CEST -> 02:00 CET
        // Samstag 24.10.2026 03:00 CEST = 01:00 UTC
        $beforeFall = new DateTimeImmutable('2026-10-24 01:00:00', new DateTimeZone('UTC'));
        $nextExpectedFall = $this->service->calculateNextExpectedAt(
            ScheduleType::Cron,
            null,
            '0 3 * * *',
            'Europe/Vienna',
            $beforeFall,
        );
        // Sonntag 25.10.2026 03:00 CET = 02:00 UTC (25 reale Stunden später!)
        self::assertSame('UTC', $nextExpectedFall->getTimezone()->getName());
        self::assertSame('2026-10-25T02:00:00Z', $nextExpectedFall->format('Y-m-d\TH:i:s\Z'));

        $nextDueFall = $this->service->calculateNextDueAt(
            ScheduleType::Cron,
            null,
            '0 3 * * *',
            'Europe/Vienna',
            600,
            $beforeFall,
        );
        self::assertSame('2026-10-25T02:10:00Z', $nextDueFall->format('Y-m-d\TH:i:s\Z'));
    }

    public function testGetUpcomingCronRunsReturnsExactUtcList(): void
    {
        $from = new DateTimeImmutable('2026-12-08 10:00:00', new DateTimeZone('UTC'));
        $runs = $this->service->getUpcomingCronRuns('*/15 * * * *', 'UTC', 4, $from);

        self::assertCount(4, $runs);
        self::assertSame('2026-12-08T10:15:00Z', $runs[0]->format('Y-m-d\TH:i:s\Z'));
        self::assertSame('2026-12-08T10:30:00Z', $runs[1]->format('Y-m-d\TH:i:s\Z'));
        self::assertSame('2026-12-08T10:45:00Z', $runs[2]->format('Y-m-d\TH:i:s\Z'));
        self::assertSame('2026-12-08T11:00:00Z', $runs[3]->format('Y-m-d\TH:i:s\Z'));
    }

    #[DataProvider('invalidCronProvider')]
    public function testInvalidCronExpressionsAndTimezonesAreRejected(string $expression, string $timezone): void
    {
        $this->expectException(ScheduleValidationException::class);
        $this->service->validateCronExpression($expression, $timezone);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function invalidCronProvider(): array
    {
        return [
            'empty' => ['', 'Europe/Vienna'],
            'too_few_fields' => ['* * *', 'Europe/Vienna'],
            'six_fields_rejected' => ['0 0 * * * 2026', 'Europe/Vienna'],
            'minute_out_of_range' => ['60 * * * *', 'Europe/Vienna'],
            'hour_out_of_range' => ['0 25 * * *', 'Europe/Vienna'],
            'impossible_feb_31' => ['0 0 31 2 *', 'Europe/Vienna'],
            'control_char_injection' => ["0 3 * * *\nrm -rf /", 'Europe/Vienna'],
            'overlong_expression' => [str_repeat('1,', 55) . '1 * * * *', 'Europe/Vienna'],
            'unknown_alias' => ['@every_second', 'Europe/Vienna'],
            'invalid_timezone' => ['0 3 * * *', 'Mars/Olympus'],
        ];
    }

    #[DataProvider('germanTranslationProvider')]
    public function testGermanCronTranslationsForStandardAndSpecialExpressions(string $expression, string $expected): void
    {
        self::assertSame($expected, $this->service->describeCronGerman($expression, 'Europe/Vienna'));
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function germanTranslationProvider(): array
    {
        return [
            'every_minute' => ['* * * * *', 'Jede Minute'],
            'every_5_minutes' => ['*/5 * * * *', 'Alle 5 Minuten'],
            'hourly_zero' => ['0 * * * *', 'Jede Stunde zur vollen Stunde'],
            'hourly_at_15' => ['15 * * * *', 'Jede Stunde um :15'],
            'every_2_hours' => ['0 */2 * * *', 'Alle 2 Stunden zur vollen Stunde'],
            'every_4_hours_at_30' => ['30 */4 * * *', 'Alle 4 Stunden um :30'],
            'daily_at_0300' => ['0 3 * * *', 'Täglich um 03:00 Uhr'],
            'daily_multiple_hours' => ['30 8,18 * * *', 'Täglich um 08:30 und 18:30 Uhr'],
            'weekdays_office_hours' => ['0 9-17 * * 1-5', 'Montag bis Freitag, jede Stunde von 09:00 bis 17:00 Uhr'],
            'weekdays_every_15_min_window' => ['*/15 8-18 * * 1-5', 'Montag bis Freitag, alle 15 Minuten zwischen 08:00 und 18:59 Uhr'],
            'weekly_sunday' => ['0 2 * * 0', 'Jeden Sonntag um 02:00 Uhr'],
            'specific_weekdays' => ['0 2 * * 1,3,5', 'Jeden Montag, Mittwoch und Freitag um 02:00 Uhr'],
            'monthly_first_day' => ['0 4 1 * *', 'Monatlich am 1. Tag um 04:00 Uhr'],
            'monthly_last_day' => ['0 4 L * *', 'Monatlich am letzten Tag des Monats um 04:00 Uhr'],
            'monthly_nearest_weekday' => ['0 9 15W * *', 'Monatlich am nächsten Werktag zum 15. um 09:00 Uhr'],
            'monthly_last_friday' => ['0 10 * * 5L', 'Monatlich am letzten Freitag um 10:00 Uhr'],
            'monthly_first_monday' => ['0 10 * * 1#1', 'Monatlich am 1. Montag um 10:00 Uhr'],
            'yearly_jan_1' => ['0 0 1 1 *', 'Jährlich am 1. Januar um 00:00 Uhr'],
            'quarterly' => ['0 6 1 1,4,7,10 *', 'Am 1. Tag, im Januar, April, Juli und Oktober um 06:00 Uhr'],
            'alias_hourly' => ['@hourly', 'Jede Stunde zur vollen Stunde'],
            'alias_daily' => ['@daily', 'Täglich um 00:00 Uhr'],
            'alias_weekly' => ['@weekly', 'Wöchentlich am Sonntag um 00:00 Uhr'],
            'alias_monthly' => ['@monthly', 'Monatlich am 1. Tag um 00:00 Uhr'],
            'alias_yearly' => ['@yearly', 'Jährlich am 1. Januar um 00:00 Uhr'],
        ];
    }

    public function testCronCheatsheetStructureIsCompleteAndAllExamplesAreValid(): void
    {
        $cheatsheet = $this->service->getCronCheatsheet();

        self::assertCount(5, $cheatsheet['fields']);
        self::assertCount(7, $cheatsheet['operators']);
        self::assertNotEmpty($cheatsheet['examples']);

        foreach ($cheatsheet['examples'] as $example) {
            $normalized = $this->service->validateCronExpression($example['expression'], 'Europe/Vienna');
            self::assertNotSame('', $normalized);
            self::assertNotSame('', trim($example['description']));
        }
    }
}
