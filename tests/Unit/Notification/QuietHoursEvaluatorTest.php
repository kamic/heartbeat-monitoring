<?php

declare(strict_types=1);

namespace App\Tests\Unit\Notification;

use App\Application\Service\Notification\QuietHoursEvaluator;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Unit-Tests für `QuietHoursEvaluator` (T5.1).
 *
 * Prüft reguläre Tagesfenster, Mitternacht-Übergänge (`22:00–07:00`) sowie Sommer-/Winterzeit
 * in IANA-Zeitzonen (z. B. `Europe/Vienna`).
 */
final class QuietHoursEvaluatorTest extends TestCase
{
    /**
     * @return array<string, array{start: string, end: string, tz: string, utcTime: string, expected: bool}>
     */
    public static function quietHoursProvider(): array
    {
        return [
            // Tagesfenster 13:00–15:00 in Europe/Vienna (Winterzeit CET = UTC+1)
            'daytime before start' => [
                'start' => '13:00',
                'end' => '15:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 11:59:00', // 12:59 CET
                'expected' => false,
            ],
            'daytime exact start inclusive' => [
                'start' => '13:00',
                'end' => '15:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 12:00:00', // 13:00 CET
                'expected' => true,
            ],
            'daytime exact end exclusive' => [
                'start' => '13:00',
                'end' => '15:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 14:00:00', // 15:00 CET
                'expected' => false,
            ],

            // Mitternacht-Übergang 22:00–07:00 in Europe/Vienna (Winterzeit CET = UTC+1)
            'overnight winter 21:59 CET false' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 20:59:00',
                'expected' => false,
            ],
            'overnight winter 22:00 CET true' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 21:00:00',
                'expected' => true,
            ],
            'overnight winter 00:30 CET true' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-08 23:30:00',
                'expected' => true,
            ],
            'overnight winter 06:59 CET true' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-09 05:59:00',
                'expected' => true,
            ],
            'overnight winter 07:00 CET false' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-12-09 06:00:00',
                'expected' => false,
            ],

            // Mitternacht-Übergang 22:00–07:00 in Sommerzeit (CEST = UTC+2)
            'overnight summer 21:59 CEST false' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-07-15 19:59:00',
                'expected' => false,
            ],
            'overnight summer 22:00 CEST true' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-07-15 20:00:00',
                'expected' => true,
            ],
            'overnight summer 07:00 CEST false' => [
                'start' => '22:00',
                'end' => '07:00',
                'tz' => 'Europe/Vienna',
                'utcTime' => '2026-07-16 05:00:00',
                'expected' => false,
            ],

            // Leeres Fenster bei identischer Start-/Endzeit
            'equal start and end is false' => [
                'start' => '00:00',
                'end' => '00:00',
                'tz' => 'UTC',
                'utcTime' => '2026-12-08 00:00:00',
                'expected' => false,
            ],
        ];
    }

    #[DataProvider('quietHoursProvider')]
    public function testQuietHoursWindowsIncludingMidnightCrossingAndDst(
        string $start,
        string $end,
        string $tz,
        string $utcTime,
        bool $expected,
    ): void {
        $evaluator = new QuietHoursEvaluator();
        $user = new User('tester', 'tester@example.test', 'hash', UserRole::Admin);
        $user->configureQuietHours(true, $start, $end, $tz);

        $utcNow = new DateTimeImmutable($utcTime, new DateTimeZone('UTC'));
        self::assertSame($expected, $evaluator->isInQuietHours($user, $utcNow));
    }

    public function testDisabledQuietHoursAlwaysReturnsFalse(): void
    {
        $evaluator = new QuietHoursEvaluator();
        $user = new User('tester', 'tester@example.test', 'hash', UserRole::Admin);
        $user->configureQuietHours(false, '22:00', '07:00', 'Europe/Vienna');

        self::assertFalse($evaluator->isInQuietHours($user, new DateTimeImmutable('2026-12-08 23:00:00', new DateTimeZone('UTC'))));
    }
}
