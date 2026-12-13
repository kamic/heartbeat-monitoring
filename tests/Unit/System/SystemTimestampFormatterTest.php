<?php

declare(strict_types=1);

namespace App\Tests\Unit\System;

use App\Application\Service\SettingsService;
use App\Application\Service\System\SystemTimestampFormatter;
use App\Infrastructure\Crypto\CryptoService;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;

final class SystemTimestampFormatterTest extends TestCase
{
    private EntityManagerInterface $em;
    private SettingsService $settings;

    protected function setUp(): void
    {
        $this->em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x11", 32));
        $this->settings = new SettingsService($this->em, $crypto);
    }

    public function testFormatsInConfiguredAppTimezoneWithSubtleUtc(): void
    {
        $this->settings->set(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna');
        $formatter = new SystemTimestampFormatter($this->settings);

        // Winterzeit (CET = UTC+1)
        $winter = $formatter->format(new DateTimeImmutable('2026-12-13 14:42:10', new DateTimeZone('UTC')));
        self::assertSame('13.12.2026 15:42:10 CET', $winter->localFormatted);
        self::assertSame('Europe/Vienna', $winter->timezoneName);
        self::assertSame('CET', $winter->timezoneAbbr);
        self::assertSame('13.12.2026 14:42:10 UTC', $winter->utcFormatted);
        self::assertSame('14:42:10 UTC', $winter->utcShort);
        self::assertFalse($winter->isUtc);
        self::assertSame('13.12.2026 15:42:10 CET (Europe/Vienna · 14:42:10 UTC)', $winter->toPlainText());

        // Sommerzeit (CEST = UTC+2)
        $summer = $formatter->format(new DateTimeImmutable('2026-07-15 10:00:00', new DateTimeZone('UTC')));
        self::assertSame('15.07.2026 12:00:00 CEST', $summer->localFormatted);
        self::assertSame('CEST', $summer->timezoneAbbr);
    }

    public function testIncludesFullUtcDateWhenLocalAndUtcDatesDiffer(): void
    {
        $this->settings->set(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna');
        $formatter = new SystemTimestampFormatter($this->settings);

        // 23:30 UTC am 13.12. ist 00:30 CET am 14.12. in Wien
        $formatted = $formatter->format(new DateTimeImmutable('2026-12-13 23:30:00', new DateTimeZone('UTC')));
        self::assertSame('14.12.2026 00:30:00 CET', $formatted->localFormatted);
        self::assertSame('13.12.2026 23:30:00 UTC', $formatted->utcShort);
        self::assertSame('14.12.2026 00:30:00 CET (Europe/Vienna · 13.12.2026 23:30:00 UTC)', $formatted->toPlainText());
    }

    public function testSuppressesDuplicateUtcWhenAppTimezoneIsUtc(): void
    {
        $this->settings->set(SettingsService::KEY_APP_TIMEZONE, 'UTC');
        $formatter = new SystemTimestampFormatter($this->settings);

        $formatted = $formatter->format(new DateTimeImmutable('2026-12-13 14:42:10', new DateTimeZone('UTC')));
        self::assertTrue($formatted->isUtc);
        self::assertSame('13.12.2026 14:42:10 UTC', $formatted->localFormatted);
        self::assertSame('13.12.2026 14:42:10 UTC', $formatted->toPlainText());
    }

    public function testInvalidTimezoneFallsBackSafelyToDefault(): void
    {
        $this->settings->set(SettingsService::KEY_APP_TIMEZONE, 'Invalid/Not_A_Zone');
        $formatter = new SystemTimestampFormatter($this->settings);

        $tz = $formatter->resolveAppTimezone();
        self::assertSame('Europe/Vienna', $tz->getName());
    }
}
