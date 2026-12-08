<?php

declare(strict_types=1);

namespace App\Application\Service\Schedule;

use Cron\CronExpression;

/**
 * Übersetzt Standard- & Spezial-Cron-Ausdrücke (5-teilig & `@`-Aliase) in verständliches Deutsch (T3.2).
 */
final readonly class CronGermanTranslator
{
    /** @var array<int, string> */
    private const array WEEKDAY_NAMES = [
        0 => 'Sonntag',
        1 => 'Montag',
        2 => 'Dienstag',
        3 => 'Mittwoch',
        4 => 'Donnerstag',
        5 => 'Freitag',
        6 => 'Samstag',
        7 => 'Sonntag',
    ];

    /** @var array<string, int> */
    private const array WEEKDAY_ALIASES = [
        'SUN' => 0,
        'MON' => 1,
        'TUE' => 2,
        'WED' => 3,
        'THU' => 4,
        'FRI' => 5,
        'SAT' => 6,
    ];

    /** @var array<int, string> */
    private const array MONTH_NAMES = [
        1 => 'Januar',
        2 => 'Februar',
        3 => 'März',
        4 => 'April',
        5 => 'Mai',
        6 => 'Juni',
        7 => 'Juli',
        8 => 'August',
        9 => 'September',
        10 => 'Oktober',
        11 => 'November',
        12 => 'Dezember',
    ];

    /** @var array<string, int> */
    private const array MONTH_ALIASES = [
        'JAN' => 1,
        'FEB' => 2,
        'MAR' => 3,
        'APR' => 4,
        'MAY' => 5,
        'JUN' => 6,
        'JUL' => 7,
        'AUG' => 8,
        'SEP' => 9,
        'OCT' => 10,
        'NOV' => 11,
        'DEC' => 12,
    ];

    /**
     * Erzeugt eine kompakte, natürliche deutsche Beschreibung eines bereits validierten Cron-Ausdrucks.
     */
    public function translate(string $expression): string
    {
        $normalized = $this->normalizeExpression($expression);

        if ($normalized === '@yearly' || $normalized === '@annually') {
            return 'Jährlich am 1. Januar um 00:00 Uhr';
        }
        if ($normalized === '@monthly') {
            return 'Monatlich am 1. Tag um 00:00 Uhr';
        }
        if ($normalized === '@weekly') {
            return 'Wöchentlich am Sonntag um 00:00 Uhr';
        }
        if ($normalized === '@daily' || $normalized === '@midnight') {
            return 'Täglich um 00:00 Uhr';
        }
        if ($normalized === '@hourly') {
            return 'Jede Stunde zur vollen Stunde';
        }

        $parts = preg_split('/\s+/', $normalized);
        if (!is_array($parts) || count($parts) !== 5) {
            return 'Benutzerdefinierter Zeitplan (' . $normalized . ')';
        }

        [$minute, $hour, $dom, $month, $dow] = $parts;

        $timePart = $this->describeTime($minute, $hour);
        $datePart = $this->describeDate($dom, $month, $dow);

        if ($datePart === null) {
            if (str_starts_with($timePart, 'Um ')) {
                return 'Täglich ' . $this->lcFirstUtf8($timePart);
            }

            return $timePart;
        }

        if (str_starts_with($timePart, 'Um ')) {
            return $datePart . ' ' . $this->lcFirstUtf8($timePart);
        }

        return $datePart . ', ' . $this->lcFirstUtf8($timePart);
    }

    /**
     * Liefert die Cheatsheet-Struktur für das Web-UI (T6.4).
     *
     * @return array{
     *     fields: list<array{position: int, name: string, range: string, special: string}>,
     *     operators: list<array{symbol: string, meaning: string, example: string}>,
     *     examples: list<array{expression: string, description: string}>
     * }
     */
    public function getCheatsheet(): array
    {
        $sampleExpressions = [
            '*/5 * * * *',
            '*/15 * * * *',
            '0 * * * *',
            '0 */6 * * *',
            '0 3 * * *',
            '30 8 * * 1-5',
            '0 2 * * 0',
            '0 4 1 * *',
            '0 4 L * *',
            '0 9 15W * *',
            '0 10 * * 1#1',
            '0 0 1 1 *',
        ];

        $examples = [];
        foreach ($sampleExpressions as $expr) {
            $examples[] = [
                'expression' => $expr,
                'description' => $this->translate($expr),
            ];
        }

        return [
            'fields' => [
                ['position' => 1, 'name' => 'Minute', 'range' => '0–59', 'special' => '* , - /'],
                ['position' => 2, 'name' => 'Stunde', 'range' => '0–23', 'special' => '* , - /'],
                ['position' => 3, 'name' => 'Tag im Monat', 'range' => '1–31', 'special' => '* , - / ? L W'],
                ['position' => 4, 'name' => 'Monat', 'range' => '1–12 oder JAN–DEC', 'special' => '* , - /'],
                ['position' => 5, 'name' => 'Wochentag', 'range' => '0–7 (0/7 = So) oder SUN–SAT', 'special' => '* , - / ? L #'],
            ],
            'operators' => [
                ['symbol' => '*', 'meaning' => 'Jeder zulässige Wert', 'example' => '* * * * * (jede Minute)'],
                ['symbol' => ',', 'meaning' => 'Aufzählung mehrerer Werte', 'example' => '0 8,20 * * * (08:00 und 20:00 Uhr)'],
                ['symbol' => '-', 'meaning' => 'Wertebereich (von–bis)', 'example' => '0 9 * * 1-5 (Montag bis Freitag)'],
                ['symbol' => '/', 'meaning' => 'Schrittweite (alle N Einheiten)', 'example' => '*/15 * * * * (alle 15 Minuten)'],
                ['symbol' => 'L', 'meaning' => 'Letzter Tag des Monats bzw. letzter Wochentag', 'example' => '0 4 L * * (letzter Tag im Monat)'],
                ['symbol' => 'W', 'meaning' => 'Nächster Werktag (Mo–Fr) zum angegebenen Tag', 'example' => '0 9 15W * * (nächster Werktag zum 15.)'],
                ['symbol' => '#', 'meaning' => 'N-ter Wochentag im Monat', 'example' => '0 10 * * 1#1 (1. Montag im Monat)'],
            ],
            'examples' => $examples,
        ];
    }

    private function normalizeExpression(string $expression): string
    {
        $trimmed = trim($expression);
        $lower = strtolower($trimmed);
        if (isset(CronExpression::MAPPINGS[$lower])) {
            return $lower;
        }

        $collapsed = preg_replace('/\s+/', ' ', $trimmed);

        return is_string($collapsed) ? $collapsed : $trimmed;
    }

    private function describeTime(string $minute, string $hour): string
    {
        // Jede Minute
        if ($minute === '*' && $hour === '*') {
            return 'Jede Minute';
        }

        // Alle N Minuten
        if (preg_match('/^\*\/(\d+)$/', $minute, $mStep) === 1 && $hour === '*') {
            $step = (int) $mStep[1];

            return $step === 1 ? 'Jede Minute' : sprintf('Alle %d Minuten', $step);
        }

        // Alle N Minuten in einem Stundenbereich (z. B. */15 8-18)
        if (preg_match('/^\*\/(\d+)$/', $minute, $mStep) === 1 && preg_match('/^(\d+)-(\d+)$/', $hour, $hRange) === 1) {
            return sprintf(
                'Alle %d Minuten zwischen %02d:00 und %02d:59 Uhr',
                (int) $mStep[1],
                (int) $hRange[1],
                (int) $hRange[2],
            );
        }

        // Feste Minute(n) + jede Stunde
        if ($this->isSimpleInt($minute) && $hour === '*') {
            $minVal = (int) $minute;

            return $minVal === 0
                ? 'Jede Stunde zur vollen Stunde'
                : sprintf('Jede Stunde um :%02d', $minVal);
        }

        // Feste Minute + alle N Stunden (z. B. 0 */2)
        if ($this->isSimpleInt($minute) && preg_match('/^\*\/(\d+)$/', $hour, $hStep) === 1) {
            $minVal = (int) $minute;
            $step = (int) $hStep[1];

            if ($step === 1) {
                return $minVal === 0
                    ? 'Jede Stunde zur vollen Stunde'
                    : sprintf('Jede Stunde um :%02d', $minVal);
            }

            return $minVal === 0
                ? sprintf('Alle %d Stunden zur vollen Stunde', $step)
                : sprintf('Alle %d Stunden um :%02d', $step, $minVal);
        }

        // Feste Minute + Stundenbereich (z. B. 0 9-17)
        if ($this->isSimpleInt($minute) && preg_match('/^(\d+)-(\d+)$/', $hour, $hRange) === 1) {
            $minVal = (int) $minute;

            return sprintf(
                'Jede Stunde von %02d:%02d bis %02d:%02d Uhr',
                (int) $hRange[1],
                $minVal,
                (int) $hRange[2],
                $minVal,
            );
        }

        // Feste Uhrzeit (z. B. 30 8)
        if ($this->isSimpleInt($minute) && $this->isSimpleInt($hour)) {
            return sprintf('Um %02d:%02d Uhr', (int) $hour, (int) $minute);
        }

        // Feste Minute + mehrere Stunden (z. B. 30 8,18)
        if ($this->isSimpleInt($minute) && $this->isIntList($hour)) {
            $minVal = (int) $minute;
            $times = array_map(
                static fn (string $h): string => sprintf('%02d:%02d', (int) $h, $minVal),
                explode(',', $hour),
            );

            return 'Um ' . $this->joinGermanList($times) . ' Uhr';
        }

        // Mehrere Minuten + feste Stunde (z. B. 0,30 8)
        if ($this->isIntList($minute) && $this->isSimpleInt($hour)) {
            $hourVal = (int) $hour;
            $times = array_map(
                static fn (string $m): string => sprintf('%02d:%02d', $hourVal, (int) $m),
                explode(',', $minute),
            );

            return 'Um ' . $this->joinGermanList($times) . ' Uhr';
        }

        // Strukturierter Fallback
        $minuteDesc = $this->describeGenericField($minute, 'Minute', 'Minuten');
        $hourDesc = $this->describeGenericField($hour, 'Stunde', 'Stunden');

        return sprintf('%s, %s', $minuteDesc, $this->lcFirstUtf8($hourDesc));
    }

    private function describeDate(string $dom, string $month, string $dow): ?string
    {
        $domWild = ($dom === '*' || $dom === '?');
        $monthWild = ($month === '*');
        $dowWild = ($dow === '*' || $dow === '?');

        // Täglich (alle Datumsfelder frei)
        if ($domWild && $monthWild && $dowWild) {
            return null;
        }

        // Kompaktes deutsches Datumsformat für festen Tag + festen Monat (z. B. "0 0 1 1 *" -> "Jährlich am 1. Januar")
        if (!$domWild && !$monthWild && $dowWild && $this->isSimpleInt($dom)) {
            $singleMonth = $this->resolveMonthName(strtoupper($month));
            if ($singleMonth !== null) {
                return sprintf('Jährlich am %d. %s', (int) $dom, $singleMonth);
            }
        }

        $segments = [];

        if (!$domWild) {
            $segments[] = $this->describeDayOfMonth($dom, $monthWild);
        }

        if (!$dowWild) {
            $segments[] = $this->describeDayOfWeek($dow);
        }

        if (!$monthWild) {
            $segments[] = 'im ' . $this->describeMonth($month);
        }

        return implode(', ', $segments);
    }

    private function describeDayOfMonth(string $dom, bool $monthWild): string
    {
        $upper = strtoupper($dom);

        if ($upper === 'L') {
            return $monthWild ? 'Monatlich am letzten Tag des Monats' : 'Am letzten Tag des Monats';
        }

        if ($upper === 'LW') {
            return $monthWild ? 'Monatlich am letzten Werktag des Monats' : 'Am letzten Werktag des Monats';
        }

        if (preg_match('/^(\d+)W$/', $upper, $matches) === 1) {
            $day = (int) $matches[1];

            return $monthWild
                ? sprintf('Monatlich am nächsten Werktag zum %d.', $day)
                : sprintf('Am nächsten Werktag zum %d.', $day);
        }

        if (preg_match('/^\*\/(\d+)$/', $upper, $matches) === 1) {
            return sprintf('Alle %d Tage', (int) $matches[1]);
        }

        if ($this->isSimpleInt($upper)) {
            $day = (int) $upper;

            return $monthWild
                ? sprintf('Monatlich am %d. Tag', $day)
                : sprintf('Am %d. Tag', $day);
        }

        if ($this->isIntList($upper)) {
            $days = array_map(static fn (string $d): string => ((int) $d) . '.', explode(',', $upper));
            $joined = $this->joinGermanList($days);

            return $monthWild ? 'Monatlich am ' . $joined . ' Tag' : 'Am ' . $joined . ' Tag';
        }

        if (preg_match('/^(\d+)-(\d+)$/', $upper, $matches) === 1) {
            return sprintf('Vom %d. bis %d. Tag des Monats', (int) $matches[1], (int) $matches[2]);
        }

        return 'Am Monatstag ' . $dom;
    }

    private function describeDayOfWeek(string $dow): string
    {
        $upper = strtoupper($dow);

        // N-ter Wochentag im Monat (z. B. 1#1 = 1. Montag, FRI#2 = 2. Freitag)
        if (preg_match('/^([0-7]|[A-Z]{3})#([1-5])$/', $upper, $matches) === 1) {
            $dayName = $this->resolveWeekdayName($matches[1]);
            $nth = (int) $matches[2];
            if ($dayName !== null) {
                return sprintf('Monatlich am %d. %s', $nth, $dayName);
            }
        }

        // Letzter Wochentag im Monat (z. B. 5L = letzter Freitag)
        if (preg_match('/^([0-7]|[A-Z]{3})L$/', $upper, $matches) === 1) {
            $dayName = $this->resolveWeekdayName($matches[1]);
            if ($dayName !== null) {
                return sprintf('Monatlich am letzten %s', $dayName);
            }
        }

        // Einzelner Wochentag
        $single = $this->resolveWeekdayName($upper);
        if ($single !== null) {
            return 'Jeden ' . $single;
        }

        // Bereich (z. B. 1-5 oder MON-FRI)
        if (preg_match('/^([0-7]|[A-Z]{3})-([0-7]|[A-Z]{3})$/', $upper, $matches) === 1) {
            $from = $this->resolveWeekdayName($matches[1]);
            $to = $this->resolveWeekdayName($matches[2]);
            if ($from !== null && $to !== null) {
                return sprintf('%s bis %s', $from, $to);
            }
        }

        // Aufzählung (z. B. 1,3,5)
        if (str_contains($upper, ',')) {
            $names = [];
            foreach (explode(',', $upper) as $item) {
                $resolved = $this->resolveWeekdayName($item);
                if ($resolved === null) {
                    $names = [];
                    break;
                }
                $names[] = $resolved;
            }
            if ($names !== []) {
                return 'Jeden ' . $this->joinGermanList($names);
            }
        }

        return 'An Wochentagen ' . $dow;
    }

    private function describeMonth(string $month): string
    {
        $upper = strtoupper($month);

        $single = $this->resolveMonthName($upper);
        if ($single !== null) {
            return $single;
        }

        if (preg_match('/^\*\/(\d+)$/', $upper, $matches) === 1) {
            return sprintf('alle %d Monate', (int) $matches[1]);
        }

        if (preg_match('/^(\d+|[A-Z]{3})-(\d+|[A-Z]{3})$/', $upper, $matches) === 1) {
            $from = $this->resolveMonthName($matches[1]);
            $to = $this->resolveMonthName($matches[2]);
            if ($from !== null && $to !== null) {
                return sprintf('%s bis %s', $from, $to);
            }
        }

        if (str_contains($upper, ',')) {
            $names = [];
            foreach (explode(',', $upper) as $item) {
                $resolved = $this->resolveMonthName($item);
                if ($resolved === null) {
                    $names = [];
                    break;
                }
                $names[] = $resolved;
            }
            if ($names !== []) {
                return $this->joinGermanList($names);
            }
        }

        return 'Monat ' . $month;
    }

    private function describeGenericField(string $field, string $singular, string $plural): string
    {
        if ($field === '*') {
            return 'Jede ' . $singular;
        }

        if (preg_match('/^\*\/(\d+)$/', $field, $matches) === 1) {
            return sprintf('Alle %d %s', (int) $matches[1], $plural);
        }

        return sprintf('%s %s', $singular, $field);
    }

    private function resolveWeekdayName(string $token): ?string
    {
        if (isset(self::WEEKDAY_ALIASES[$token])) {
            return self::WEEKDAY_NAMES[self::WEEKDAY_ALIASES[$token]];
        }

        if (preg_match('/^[0-7]$/', $token) === 1) {
            return self::WEEKDAY_NAMES[(int) $token] ?? null;
        }

        return null;
    }

    private function resolveMonthName(string $token): ?string
    {
        if (isset(self::MONTH_ALIASES[$token])) {
            return self::MONTH_NAMES[self::MONTH_ALIASES[$token]];
        }

        if (preg_match('/^(?:[1-9]|1[0-2])$/', $token) === 1) {
            return self::MONTH_NAMES[(int) $token] ?? null;
        }

        return null;
    }

    private function isSimpleInt(string $value): bool
    {
        return preg_match('/^\d+$/', $value) === 1;
    }

    private function isIntList(string $value): bool
    {
        return preg_match('/^\d+(?:,\d+)+$/', $value) === 1;
    }

    /**
     * @param list<string> $items
     */
    private function joinGermanList(array $items): string
    {
        $count = count($items);
        if ($count === 0) {
            return '';
        }
        if ($count === 1) {
            return $items[0];
        }
        if ($count === 2) {
            return $items[0] . ' und ' . $items[1];
        }

        $last = array_pop($items);

        return implode(', ', $items) . ' und ' . $last;
    }

    private function lcFirstUtf8(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $first = mb_substr($text, 0, 1, 'UTF-8');
        $rest = mb_substr($text, 1, null, 'UTF-8');

        return mb_strtolower($first, 'UTF-8') . $rest;
    }
}
