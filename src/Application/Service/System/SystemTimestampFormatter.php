<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Application\Service\SettingsService;
use DateTimeImmutable;
use DateTimeZone;
use Throwable;

/**
 * Zentrale Zeitstempel-Formatierung gemäß `app.timezone` inkl. dezenter UTC-Zusatzinfo (E-010).
 */
final readonly class SystemTimestampFormatter
{
    public const string DEFAULT_TIMEZONE = 'Europe/Vienna';
    public const string DEFAULT_FORMAT = 'd.m.Y H:i:s';

    public function __construct(
        private SettingsService $settingsService,
    ) {
    }

    public function resolveAppTimezone(): DateTimeZone
    {
        $raw = trim($this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, self::DEFAULT_TIMEZONE) ?? self::DEFAULT_TIMEZONE);

        return $this->parseTimezoneOrFallback($raw, self::DEFAULT_TIMEZONE);
    }

    public function resolveTimezone(?string $preferredTimezone): DateTimeZone
    {
        if ($preferredTimezone !== null && trim($preferredTimezone) !== '') {
            return $this->parseTimezoneOrFallback(trim($preferredTimezone), $this->resolveAppTimezone()->getName());
        }

        return $this->resolveAppTimezone();
    }

    public function format(
        DateTimeImmutable $timestamp,
        ?DateTimeZone $overrideTimezone = null,
        string $format = self::DEFAULT_FORMAT,
    ): FormattedTimestamp {
        $utcTz = new DateTimeZone('UTC');
        $utc = $timestamp->setTimezone($utcTz);
        $targetTz = $overrideTimezone ?? $this->resolveAppTimezone();
        $local = $utc->setTimezone($targetTz);

        $tzName = $targetTz->getName();
        $isUtc = strtoupper($tzName) === 'UTC' || strtoupper($tzName) === 'ETC/UTC';
        $abbr = $local->format('T');
        if (preg_match('/^[+-]\d{2}:?\d{2}$/', $abbr) === 1) {
            $abbr = 'UTC' . $local->format('P');
        }

        $localFormatted = $isUtc
            ? $utc->format($format) . ' UTC'
            : $local->format($format) . ' ' . $abbr;

        $utcFormatted = $utc->format($format) . ' UTC';
        $sameDate = $local->format('Y-m-d') === $utc->format('Y-m-d');
        $utcTimeOnlyFormat = str_contains($format, ':s') ? 'H:i:s' : 'H:i';
        $utcShort = $sameDate
            ? $utc->format($utcTimeOnlyFormat) . ' UTC'
            : $utcFormatted;

        return new FormattedTimestamp(
            localFormatted: $localFormatted,
            timezoneName: $tzName,
            timezoneAbbr: $isUtc ? 'UTC' : $abbr,
            utcFormatted: $utcFormatted,
            utcShort: $utcShort,
            isUtc: $isUtc,
        );
    }

    private function parseTimezoneOrFallback(string $candidate, string $fallback): DateTimeZone
    {
        if ($candidate !== '') {
            try {
                return new DateTimeZone($candidate);
            } catch (Throwable) {
                // Ungültige Zeitzone fällt auf Fallback zurück
            }
        }

        try {
            return new DateTimeZone($fallback);
        } catch (Throwable) {
            return new DateTimeZone('UTC');
        }
    }
}
