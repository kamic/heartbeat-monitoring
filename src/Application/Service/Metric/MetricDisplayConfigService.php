<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use App\Application\Service\Device\DeviceValidationException;
use App\Domain\Entity\MetricRule;
use Throwable;

/**
 * Verwaltet die pro Gerät konfigurierbare Metrik-Anzeige sowie die 3-stufige Smart-Default-Priorisierung (E-013).
 *
 * Priorisierungs-Reihenfolge im Smart-Default:
 * 1. Metriken mit aktiver Schwellwertregel (`critical` vor `warning` vor `info`)
 * 2. Bekannte System-Kern-Metriken (CPU, RAM, Disk, Load, Temperatur, Failed Units, Reboot, Security-Updates, Swap, Uptime)
 * 3. Übrige Metriken (numerische vor textlichen, jeweils natürlich-alphabetisch)
 */
final class MetricDisplayConfigService
{
    public const int MAX_PREVIEW_KEYS = 4;
    public const int MAX_OVERVIEW_CHART_KEYS = 8;
    public const int DEFAULT_OVERVIEW_CHART_COUNT = 4;
    public const int DEFAULT_OVERVIEW_CURRENT_METRICS_COUNT = 6;
    private const string KEY_PATTERN = '/^[a-zA-Z0-9_.:\/-]{1,64}$/';

    /**
     * Gewichtete Kern-Metriken (exakte Schlüssel in Kleinbuchstaben -> Gewicht).
     *
     * @var array<string, int>
     */
    private const array CORE_METRIC_WEIGHTS = [
        'cpu_percent' => 10,
        'cpu_usage' => 11,
        'cpu_pct' => 12,
        'cpu' => 13,
        'memory_percent' => 20,
        'mem_percent' => 21,
        'ram_percent' => 22,
        'memory_used_percent' => 23,
        'memory_usage' => 24,
        'disk_percent' => 30,
        'disk_root_percent' => 31,
        'disk_used_percent' => 32,
        'disk_usage' => 33,
        'root_disk_percent' => 34,
        'load_1m' => 40,
        'load_5m' => 41,
        'load_15m' => 42,
        'load' => 43,
        'cpu_temp_c' => 50,
        'cpu_temp' => 51,
        'temp_c' => 52,
        'temperature' => 53,
        'temp' => 54,
        'failed_units' => 60,
        'systemd_failed' => 61,
        'reboot_required' => 65,
        'updates_security' => 70,
        'security_updates' => 71,
        'swap_percent' => 75,
        'uptime_seconds' => 80,
        'uptime' => 81,
    ];

    /**
     * Substring-Muster für Kern-Metriken mit Suffixen (z. B. `disk_percent_data`, `temp_nvme0`).
     *
     * @var array<string, int>
     */
    private const array CORE_METRIC_PATTERNS = [
        'cpu_percent' => 15,
        'cpu' => 18,
        'mem' => 25,
        'ram' => 26,
        'disk' => 35,
        'load' => 45,
        'temp' => 55,
        'failed' => 62,
        'reboot' => 66,
        'security' => 72,
        'swap' => 76,
        'uptime' => 82,
    ];

    public function parse(?string $rawJson): MetricDisplayConfig
    {
        if ($rawJson === null || trim($rawJson) === '') {
            return new MetricDisplayConfig();
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($rawJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return new MetricDisplayConfig();
        }

        if (!is_array($decoded)) {
            return new MetricDisplayConfig();
        }

        $previewKeys = $this->sanitizeKeyList($decoded['preview_keys'] ?? [], self::MAX_PREVIEW_KEYS);
        $chartKeys = $this->sanitizeKeyList($decoded['chart_keys'] ?? [], self::MAX_OVERVIEW_CHART_KEYS);

        return new MetricDisplayConfig(
            previewKeys: $previewKeys,
            chartKeys: $chartKeys,
        );
    }

    public function encode(MetricDisplayConfig $config): ?string
    {
        if ($config->isDefault()) {
            return null;
        }

        return json_encode([
            'preview_keys' => $config->previewKeys,
            'chart_keys' => $config->chartKeys,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * Validiert Nutzereingaben aus dem Admin-Konfigurationsformular (ASVS V5.2.1).
     *
     * @param list<mixed> $rawPreviewKeys
     * @param list<mixed> $rawChartKeys
     */
    public function validateAndNormalize(array $rawPreviewKeys, array $rawChartKeys): MetricDisplayConfig
    {
        $errors = [];

        $previewKeys = $this->validateKeyList($rawPreviewKeys, 'Vorschau-Metriken', self::MAX_PREVIEW_KEYS, $errors);
        $chartKeys = $this->validateKeyList($rawChartKeys, 'Übersichts-Grafiken', self::MAX_OVERVIEW_CHART_KEYS, $errors);

        if ($errors !== []) {
            throw new DeviceValidationException($errors);
        }

        return new MetricDisplayConfig(
            previewKeys: $previewKeys,
            chartKeys: $chartKeys,
        );
    }

    /**
     * Erzeugt eine Map `metric_key => höchste aktive Severity` (`critical` > `warning` > `info`).
     *
     * @param list<MetricRule> $metricRules
     *
     * @return array<string, string>
     */
    public function buildRuleSeverityMap(array $metricRules): array
    {
        $map = [];
        foreach ($metricRules as $rule) {
            if (!$rule->isEnabled()) {
                continue;
            }
            $key = $rule->getMetricKey();
            $severity = $rule->getSeverity()->value;
            if (!isset($map[$key]) || $this->severityWeight($severity) < $this->severityWeight($map[$key])) {
                $map[$key] = $severity;
            }
        }

        return $map;
    }

    /**
     * Sortiert alle verfügbaren Metrik-Schlüssel nach der 3-stufigen Smart-Default-Priorität.
     *
     * @param list<string> $availableKeys
     * @param array<string, string> $ruleSeveritiesByKey
     * @param array<string, bool> $numericKeys Map `metric_key => true` für numerische Metriken
     *
     * @return list<string>
     */
    public function rankMetricKeys(
        array $availableKeys,
        array $ruleSeveritiesByKey = [],
        array $numericKeys = [],
    ): array {
        $unique = array_values(array_unique($availableKeys));
        usort($unique, function (string $a, string $b) use ($ruleSeveritiesByKey, $numericKeys): int {
            $weightA = $this->computeSmartWeight($a, $ruleSeveritiesByKey, $numericKeys);
            $weightB = $this->computeSmartWeight($b, $ruleSeveritiesByKey, $numericKeys);
            if ($weightA !== $weightB) {
                return $weightA <=> $weightB;
            }

            return strnatcasecmp($a, $b);
        });

        return $unique;
    }

    /**
     * Wählt bis zu 4 Vorschau-Metriken (konfiguriert oder Smart-Default).
     *
     * @param list<string> $availableKeys
     * @param array<string, string> $ruleSeveritiesByKey
     * @param array<string, bool> $numericKeys
     *
     * @return list<string>
     */
    public function selectPreviewKeys(
        array $availableKeys,
        MetricDisplayConfig $config,
        array $ruleSeveritiesByKey = [],
        array $numericKeys = [],
    ): array {
        if ($availableKeys === []) {
            return [];
        }

        $availableSet = array_fill_keys($availableKeys, true);
        if ($config->hasCustomPreview()) {
            $selected = [];
            foreach ($config->previewKeys as $key) {
                if (isset($availableSet[$key])) {
                    $selected[] = $key;
                }
                if (count($selected) >= self::MAX_PREVIEW_KEYS) {
                    break;
                }
            }
            if ($selected !== []) {
                return $selected;
            }
        }

        return array_slice(
            $this->rankMetricKeys($availableKeys, $ruleSeveritiesByKey, $numericKeys),
            0,
            self::MAX_PREVIEW_KEYS,
        );
    }

    /**
     * Wählt die Verlaufsgrafik-Metriken für `/devices/{id}` (konfiguriert oder Top-4 Smart-Default).
     *
     * @param list<string> $availableNumericKeys
     * @param array<string, string> $ruleSeveritiesByKey
     *
     * @return list<string>
     */
    public function selectOverviewChartKeys(
        array $availableNumericKeys,
        MetricDisplayConfig $config,
        array $ruleSeveritiesByKey = [],
    ): array {
        if ($availableNumericKeys === []) {
            return [];
        }

        $availableSet = array_fill_keys($availableNumericKeys, true);
        if ($config->hasCustomCharts()) {
            $selected = [];
            foreach ($config->chartKeys as $key) {
                if (isset($availableSet[$key])) {
                    $selected[] = $key;
                }
                if (count($selected) >= self::MAX_OVERVIEW_CHART_KEYS) {
                    break;
                }
            }
            if ($selected !== []) {
                return $selected;
            }
        }

        $numericMap = array_fill_keys($availableNumericKeys, true);

        return array_slice(
            $this->rankMetricKeys($availableNumericKeys, $ruleSeveritiesByKey, $numericMap),
            0,
            self::DEFAULT_OVERVIEW_CHART_COUNT,
        );
    }

    /**
     * Wählt die kompakte Übersicht der aktuellen Metrik-Karten auf `/devices/{id}` (gepinnte + Smart-Default bis max. 6).
     *
     * @param list<string> $availableKeys
     * @param array<string, string> $ruleSeveritiesByKey
     * @param array<string, bool> $numericKeys
     *
     * @return list<string>
     */
    public function selectOverviewCurrentMetricKeys(
        array $availableKeys,
        MetricDisplayConfig $config,
        array $ruleSeveritiesByKey = [],
        array $numericKeys = [],
    ): array {
        if ($availableKeys === []) {
            return [];
        }

        $availableSet = array_fill_keys($availableKeys, true);
        $selected = [];
        $seen = [];

        foreach (array_merge($config->previewKeys, $config->chartKeys) as $pinnedKey) {
            if (isset($availableSet[$pinnedKey]) && !isset($seen[$pinnedKey])) {
                $selected[] = $pinnedKey;
                $seen[$pinnedKey] = true;
                if (count($selected) >= self::MAX_OVERVIEW_CHART_KEYS) {
                    return $selected;
                }
            }
        }

        if (count($selected) >= self::DEFAULT_OVERVIEW_CURRENT_METRICS_COUNT) {
            return $selected;
        }

        foreach ($this->rankMetricKeys($availableKeys, $ruleSeveritiesByKey, $numericKeys) as $rankedKey) {
            if (!isset($seen[$rankedKey])) {
                $selected[] = $rankedKey;
                $seen[$rankedKey] = true;
                if (count($selected) >= self::DEFAULT_OVERVIEW_CURRENT_METRICS_COUNT) {
                    break;
                }
            }
        }

        return $selected;
    }

    /**
     * @param array<string, string> $ruleSeveritiesByKey
     * @param array<string, bool> $numericKeys
     */
    private function computeSmartWeight(string $key, array $ruleSeveritiesByKey, array $numericKeys): int
    {
        if (isset($ruleSeveritiesByKey[$key])) {
            return $this->severityWeight($ruleSeveritiesByKey[$key]);
        }

        $lower = strtolower($key);
        if (isset(self::CORE_METRIC_WEIGHTS[$lower])) {
            return self::CORE_METRIC_WEIGHTS[$lower];
        }

        foreach (self::CORE_METRIC_PATTERNS as $needle => $weight) {
            if (str_contains($lower, $needle)) {
                return $weight;
            }
        }

        return isset($numericKeys[$key]) ? 100 : 200;
    }

    private function severityWeight(string $severity): int
    {
        return match (strtolower($severity)) {
            'critical' => 0,
            'warning' => 1,
            'info' => 2,
            default => 3,
        };
    }

    /**
     * @return list<string>
     */
    private function sanitizeKeyList(mixed $raw, int $maxCount): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $result = [];
        $seen = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                continue;
            }
            $trimmed = trim($item);
            if ($trimmed === '' || preg_match(self::KEY_PATTERN, $trimmed) !== 1) {
                continue;
            }
            if (isset($seen[$trimmed])) {
                continue;
            }
            $result[] = $trimmed;
            $seen[$trimmed] = true;
            if (count($result) >= $maxCount) {
                break;
            }
        }

        return $result;
    }

    /**
     * @param list<mixed> $raw
     * @param list<string> $errors
     *
     * @return list<string>
     */
    private function validateKeyList(array $raw, string $label, int $maxCount, array &$errors): array
    {
        $result = [];
        $seen = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                $errors[] = sprintf('%s enthalten einen ungültigen Metrik-Schlüssel.', $label);
                continue;
            }
            $trimmed = trim($item);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match(self::KEY_PATTERN, $trimmed) !== 1) {
                $errors[] = sprintf('Ungültiger Metrik-Schlüssel „%s“ in %s.', mb_substr($trimmed, 0, 32, 'UTF-8'), $label);
                continue;
            }
            if (!isset($seen[$trimmed])) {
                $result[] = $trimmed;
                $seen[$trimmed] = true;
            }
        }

        if (count($result) > $maxCount) {
            $errors[] = sprintf('Für %s können maximal %d Metriken ausgewählt werden.', $label, $maxCount);
        }

        return $result;
    }
}
