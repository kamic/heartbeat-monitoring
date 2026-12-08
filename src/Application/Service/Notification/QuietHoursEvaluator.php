<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use App\Domain\Entity\User;
use DateTimeImmutable;
use DateTimeZone;
use Exception;

/**
 * Prüft benutzerspezifische Ruhezeiten (Quiet Hours) unter Berücksichtigung der IANA-Zeitzone
 * inkl. Mitternacht-Übergang (z. B. 22:00–07:00) sowie Sommer-/Winterzeit (ADR-10, T5.1).
 */
final readonly class QuietHoursEvaluator
{
    private const string TIME_PATTERN = '/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/';

    public function isInQuietHours(User $user, DateTimeImmutable $utcNow): bool
    {
        if (!$user->isQuietHoursEnabled()) {
            return false;
        }

        return $this->isWithinWindow(
            $user->getQuietHoursStart(),
            $user->getQuietHoursEnd(),
            $user->getQuietHoursTz(),
            $utcNow,
        );
    }

    public function isWithinWindow(
        ?string $startHm,
        ?string $endHm,
        string $timezone,
        DateTimeImmutable $utcNow,
    ): bool {
        if ($startHm === null || $endHm === null) {
            return false;
        }

        $startMinutes = $this->parseMinutes($startHm);
        $endMinutes = $this->parseMinutes($endHm);
        if ($startMinutes === null || $endMinutes === null) {
            return false;
        }

        // Identische Start- und Endzeit entspricht einem leeren Fenster (keine Dauer-Stummschaltung)
        if ($startMinutes === $endMinutes) {
            return false;
        }

        try {
            $tz = new DateTimeZone(trim($timezone) !== '' ? trim($timezone) : 'UTC');
        } catch (Exception) {
            $tz = new DateTimeZone('UTC');
        }

        $localTime = $utcNow->setTimezone($tz);
        $currentMinutes = ((int) $localTime->format('H') * 60) + (int) $localTime->format('i');

        // Reguläres Tagesfenster (z. B. 13:00–15:00): inkl. Start, exkl. Ende
        if ($startMinutes < $endMinutes) {
            return $currentMinutes >= $startMinutes && $currentMinutes < $endMinutes;
        }

        // Mitternacht-Übergang (z. B. 22:00–07:00): [22:00..23:59] ODER [00:00..06:59]
        return $currentMinutes >= $startMinutes || $currentMinutes < $endMinutes;
    }

    private function parseMinutes(string $hm): ?int
    {
        $trimmed = trim($hm);
        if (preg_match(self::TIME_PATTERN, $trimmed) !== 1) {
            return null;
        }

        $parts = explode(':', $trimmed, 2);

        return ((int) $parts[0] * 60) + (int) $parts[1];
    }
}
