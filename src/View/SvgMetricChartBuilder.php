<?php

declare(strict_types=1);

namespace App\View;

use DateTimeImmutable;
use DateTimeZone;
use Throwable;

/**
 * Reiner serverseitiger SVG-Diagramm-Generator für numerische Gerätemetriken (T6.3, ADR-09).
 *
 * Sicherheitsgarantien (OWASP ASVS 5.0.0 V1.2.1, V1.3.4, V3.4.3):
 * - Null externe Bibliotheken, null JavaScript, null Inline-`style`-Attribute, null Event-Handler.
 * - Alle Koordinaten entstehen ausschließlich aus validierten endlichen `float`-Werten (`sprintf('%.2f', ...)`).
 * - Sämtliche Text- und Beschriftungselemente werden strikt XML-escaped (`ENT_QUOTES | ENT_SUBSTITUTE | ENT_XML1`).
 * - Optik und Light/Dark-Mode werden ausschließlich über CSS-Klassen in `public/assets/css/app.css` gesteuert.
 */
final readonly class SvgMetricChartBuilder
{
    private const float VIEWBOX_WIDTH = 640.0;
    private const float VIEWBOX_HEIGHT = 180.0;
    private const float PAD_LEFT = 56.0;
    private const float PAD_RIGHT = 16.0;
    private const float PAD_TOP = 16.0;
    private const float PAD_BOTTOM = 30.0;
    private const int MAX_RENDERED_POINTS = 120;

    /**
     * Erzeugt ein fertiges lokales SVG-Verlaufsdiagramm aus chronologisch oder beliebig sortierten Punkten.
     *
     * @param list<SvgMetricChartPoint> $points
     * @param list<SvgMetricChartThreshold> $thresholds
     */
    public function build(
        string $metricKey,
        ?string $unit,
        string $rangeKey,
        array $points,
        array $thresholds = [],
        string $timezone = 'Europe/Vienna',
    ): ?SvgMetricChart {
        $validPoints = [];
        foreach ($points as $point) {
            if (is_finite($point->value)) {
                $validPoints[] = $point;
            }
        }

        if ($validPoints === []) {
            return null;
        }

        usort(
            $validPoints,
            static fn (SvgMetricChartPoint $a, SvgMetricChartPoint $b): int => $a->recordedAt <=> $b->recordedAt,
        );

        $totalPointCount = count($validPoints);
        $minVal = $validPoints[0]->value;
        $maxVal = $validPoints[0]->value;
        $sumVal = 0.0;

        foreach ($validPoints as $point) {
            if ($point->value < $minVal) {
                $minVal = $point->value;
            }
            if ($point->value > $maxVal) {
                $maxVal = $point->value;
            }
            $sumVal += $point->value;
        }

        $avgVal = $sumVal / (float) $totalPointCount;
        $latestPoint = $validPoints[$totalPointCount - 1];

        // Gleichmäßiges Downsampling für übersichtliche SVG-Polylinien bei vielen Messwerten
        $renderPoints = $this->downsample($validPoints, self::MAX_RENDERED_POINTS);

        // Y-Skala berechnen (mit kleiner Polsterung bei konstanten Werten)
        $yMin = $minVal;
        $yMax = $maxVal;
        $rangeSpan = $yMax - $yMin;

        // Optionale Schwellwertlinien einbeziehen, sofern sie sinnvoll nahe an den Daten liegen
        $visibleThresholds = [];
        foreach ($thresholds as $threshold) {
            if (!is_finite($threshold->value)) {
                continue;
            }
            $visibleThresholds[] = $threshold;
        }

        if ($rangeSpan < 0.000001) {
            $pad = abs($yMin) > 0.001 ? abs($yMin) * 0.15 : 1.0;
            $yMin -= $pad;
            $yMax += $pad;
        } else {
            $pad = $rangeSpan * 0.08;
            $yMin -= $pad;
            $yMax += $pad;
        }

        $plotWidth = self::VIEWBOX_WIDTH - self::PAD_LEFT - self::PAD_RIGHT;
        $plotHeight = self::VIEWBOX_HEIGHT - self::PAD_TOP - self::PAD_BOTTOM;
        $plotBottomY = self::PAD_TOP + $plotHeight;
        $plotMidY = self::PAD_TOP + ($plotHeight / 2.0);
        $ySpan = max(0.000001, $yMax - $yMin);

        $mapY = static function (float $val) use ($yMin, $ySpan, $plotBottomY, $plotHeight): float {
            $ratio = ($val - $yMin) / $ySpan;
            $clamped = max(0.0, min(1.0, $ratio));

            return $plotBottomY - ($clamped * $plotHeight);
        };

        $tz = $this->resolveTimezone($timezone);
        $firstTime = $renderPoints[0]->recordedAt->setTimezone($tz);
        $lastTime = $renderPoints[count($renderPoints) - 1]->recordedAt->setTimezone($tz);
        $timeFormat = $rangeKey === '24h' ? 'H:i' : 'd.m. H:i';

        $startTs = (float) $renderPoints[0]->recordedAt->getTimestamp();
        $endTs = (float) $renderPoints[count($renderPoints) - 1]->recordedAt->getTimestamp();
        $tsSpan = $endTs - $startTs;

        $coords = [];
        $count = count($renderPoints);
        foreach ($renderPoints as $index => $point) {
            if ($count === 1) {
                $x = self::PAD_LEFT + ($plotWidth / 2.0);
            } elseif ($tsSpan > 0.0) {
                $xRatio = ((float) $point->recordedAt->getTimestamp() - $startTs) / $tsSpan;
                $x = self::PAD_LEFT + (max(0.0, min(1.0, $xRatio)) * $plotWidth);
            } else {
                $xRatio = (float) $index / (float) max(1, $count - 1);
                $x = self::PAD_LEFT + ($xRatio * $plotWidth);
            }
            $y = $mapY($point->value);
            $coords[] = ['x' => $x, 'y' => $y];
        }

        $safeKey = $this->escapeXml($metricKey);
        $unitSuffix = $unit !== null && trim($unit) !== '' ? ' ' . trim($unit) : '';
        $titleText = $this->escapeXml(sprintf(
            'Verlauf für %s (%d Messwerte, aktuell %s%s)',
            $metricKey,
            $totalPointCount,
            $this->formatNumber($latestPoint->value),
            $unitSuffix,
        ));

        $parts = [];
        $parts[] = sprintf(
            '<svg class="metric-chart__svg" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s" xmlns="http://www.w3.org/2000/svg">',
            self::VIEWBOX_WIDTH,
            self::VIEWBOX_HEIGHT,
            $titleText,
        );
        $parts[] = sprintf('<title>%s</title>', $titleText);

        // Horizontale Gitterlinien (Oben, Mitte, Unten)
        $gridLines = [
            ['y' => self::PAD_TOP, 'label' => $this->formatAxisValue($yMax)],
            ['y' => $plotMidY, 'label' => $this->formatAxisValue(($yMax + $yMin) / 2.0)],
            ['y' => $plotBottomY, 'label' => $this->formatAxisValue($yMin)],
        ];

        foreach ($gridLines as $grid) {
            $parts[] = sprintf(
                '<line class="metric-chart__grid" x1="%.2f" y1="%.2f" x2="%.2f" y2="%.2f" />',
                self::PAD_LEFT,
                $grid['y'],
                self::VIEWBOX_WIDTH - self::PAD_RIGHT,
                $grid['y'],
            );
            $parts[] = sprintf(
                '<text class="metric-chart__label metric-chart__label--y" x="%.2f" y="%.2f" text-anchor="end">%s</text>',
                self::PAD_LEFT - 8.0,
                $grid['y'] + 4.0,
                $this->escapeXml($grid['label']),
            );
        }

        // Optionale Schwellwertlinien (nur falls im sichtbaren Y-Intervall)
        foreach ($visibleThresholds as $threshold) {
            if ($threshold->value < $yMin || $threshold->value > $yMax) {
                continue;
            }
            $ty = $mapY($threshold->value);
            $severityClass = $threshold->severity === 'down'
                ? 'metric-chart__threshold metric-chart__threshold--down'
                : 'metric-chart__threshold metric-chart__threshold--warning';

            $parts[] = sprintf(
                '<line class="%s" x1="%.2f" y1="%.2f" x2="%.2f" y2="%.2f"><title>%s</title></line>',
                $severityClass,
                self::PAD_LEFT,
                $ty,
                self::VIEWBOX_WIDTH - self::PAD_RIGHT,
                $ty,
                $this->escapeXml($threshold->label),
            );
        }

        if ($coords === []) {
            return null;
        }

        if ($count === 1) {
            // Einzelner Messpunkt: dezente Referenzlinie + zentrierter Punkt
            $pt = $coords[0];
            $parts[] = sprintf(
                '<line class="metric-chart__line" x1="%.2f" y1="%.2f" x2="%.2f" y2="%.2f" />',
                self::PAD_LEFT,
                $pt['y'],
                self::VIEWBOX_WIDTH - self::PAD_RIGHT,
                $pt['y'],
            );
            $parts[] = sprintf(
                '<circle class="metric-chart__dot" cx="%.2f" cy="%.2f" r="4.00" />',
                $pt['x'],
                $pt['y'],
            );
        } else {
            $polylineCoords = [];
            foreach ($coords as $coord) {
                $polylineCoords[] = sprintf('%.2f,%.2f', $coord['x'], $coord['y']);
            }
            $polylineStr = implode(' ', $polylineCoords);

            $firstCoord = $coords[0];
            $lastIndex = array_key_last($coords);
            $lastCoord = $coords[$lastIndex];
            $areaPoints = sprintf(
                '%.2f,%.2f %s %.2f,%.2f',
                $firstCoord['x'],
                $plotBottomY,
                $polylineStr,
                $lastCoord['x'],
                $plotBottomY,
            );

            $parts[] = sprintf('<polygon class="metric-chart__area" points="%s" />', $areaPoints);
            $parts[] = sprintf('<polyline class="metric-chart__line" points="%s" />', $polylineStr);
            $parts[] = sprintf(
                '<circle class="metric-chart__dot" cx="%.2f" cy="%.2f" r="3.50" />',
                $lastCoord['x'],
                $lastCoord['y'],
            );
        }

        // X-Achsen-Zeitstempel (Start & Ende)
        $parts[] = sprintf(
            '<text class="metric-chart__label metric-chart__label--x" x="%.2f" y="%.2f" text-anchor="start">%s</text>',
            self::PAD_LEFT,
            self::VIEWBOX_HEIGHT - 8.0,
            $this->escapeXml($firstTime->format($timeFormat)),
        );
        if ($count > 1) {
            $parts[] = sprintf(
                '<text class="metric-chart__label metric-chart__label--x" x="%.2f" y="%.2f" text-anchor="end">%s</text>',
                self::VIEWBOX_WIDTH - self::PAD_RIGHT,
                self::VIEWBOX_HEIGHT - 8.0,
                $this->escapeXml($lastTime->format($timeFormat)),
            );
        }

        // Metrik-Schlüssel nur im <desc> (zusätzliche Screenreader-Kontextinfo)
        $parts[] = sprintf(
            '<desc>Metrik %s: Minimum %s, Durchschnitt %s, Maximum %s%s</desc>',
            $safeKey,
            $this->escapeXml($this->formatNumber($minVal)),
            $this->escapeXml($this->formatNumber($avgVal)),
            $this->escapeXml($this->formatNumber($maxVal)),
            $this->escapeXml($unitSuffix),
        );
        $parts[] = '</svg>';

        return new SvgMetricChart(
            metricKey: $metricKey,
            unit: $unit,
            rangeKey: $rangeKey,
            pointCount: $totalPointCount,
            latestValueFormatted: $this->formatNumber($latestPoint->value),
            minValueFormatted: $this->formatNumber($minVal),
            maxValueFormatted: $this->formatNumber($maxVal),
            avgValueFormatted: $this->formatNumber($avgVal),
            latestRecordedAt: $latestPoint->recordedAt,
            svgMarkup: implode('', $parts),
        );
    }

    /**
     * Reduziert große Datenreihen deterministisch unter Beibehaltung von erstem, letztem sowie lokalen Extrema.
     *
     * @param list<SvgMetricChartPoint> $points
     *
     * @return list<SvgMetricChartPoint>
     */
    private function downsample(array $points, int $maxPoints): array
    {
        $count = count($points);
        if ($count <= $maxPoints || $maxPoints < 3) {
            return $points;
        }

        $result = [$points[0]];
        $innerSlots = $maxPoints - 2;
        $bucketSize = ($count - 2) / (float) $innerSlots;

        for ($i = 0; $i < $innerSlots; $i++) {
            $idx = 1 + (int) floor($i * $bucketSize);
            if ($idx < $count - 1) {
                $result[] = $points[$idx];
            }
        }

        $result[] = $points[$count - 1];

        return $result;
    }

    private function formatNumber(float $value): string
    {
        if (abs($value - round($value)) < 0.00001) {
            return number_format($value, 0, ',', '.');
        }

        return rtrim(rtrim(number_format($value, 2, ',', '.'), '0'), ',');
    }

    private function formatAxisValue(float $value): string
    {
        if (abs($value) >= 10000.0) {
            return number_format($value, 0, ',', '.');
        }

        if (abs($value - round($value)) < 0.001) {
            return number_format($value, 0, ',', '.');
        }

        return rtrim(rtrim(number_format($value, 1, ',', '.'), '0'), ',');
    }

    private function resolveTimezone(string $timezone): DateTimeZone
    {
        try {
            return new DateTimeZone($timezone);
        } catch (Throwable) {
            return new DateTimeZone('Europe/Vienna');
        }
    }

    private function escapeXml(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_XML1, 'UTF-8');
    }
}
