<?php

declare(strict_types=1);

namespace App\Tests\Unit\Metric;

use App\Application\Service\Device\DeviceValidationException;
use App\Application\Service\Metric\MetricDisplayConfig;
use App\Application\Service\Metric\MetricDisplayConfigService;
use PHPUnit\Framework\TestCase;

final class MetricDisplayConfigServiceTest extends TestCase
{
    public function testSmartDefaultRanksActiveRulesBeforeCoreMetricsBeforeOthers(): void
    {
        $service = new MetricDisplayConfigService();

        $available = [
            'aaa_custom_text',
            'bbb_custom_num',
            'uptime_seconds',
            'disk_percent',
            'cpu_percent',
            'memory_percent',
            'custom_warn_metric',
            'custom_crit_metric',
            'load_1m',
        ];
        $ruleSeverities = [
            'custom_warn_metric' => 'warning',
            'custom_crit_metric' => 'critical',
        ];
        $numericKeys = [
            'bbb_custom_num' => true,
            'uptime_seconds' => true,
            'disk_percent' => true,
            'cpu_percent' => true,
            'memory_percent' => true,
            'custom_warn_metric' => true,
            'custom_crit_metric' => true,
            'load_1m' => true,
        ];

        $ranked = $service->rankMetricKeys($available, $ruleSeverities, $numericKeys);

        self::assertSame([
            'custom_crit_metric',
            'custom_warn_metric',
            'cpu_percent',
            'memory_percent',
            'disk_percent',
            'load_1m',
            'uptime_seconds',
            'bbb_custom_num',
            'aaa_custom_text',
        ], $ranked);

        // Vorschau wählt Top 4 statt der ersten 4 aus der Eingabeliste
        $preview = $service->selectPreviewKeys($available, new MetricDisplayConfig(), $ruleSeverities, $numericKeys);
        self::assertSame(['custom_crit_metric', 'custom_warn_metric', 'cpu_percent', 'memory_percent'], $preview);
    }

    public function testCustomSelectionOverridesSmartDefaultAndFallsBackWhenEmpty(): void
    {
        $service = new MetricDisplayConfigService();
        $available = ['cpu_percent', 'memory_percent', 'disk_percent', 'load_1m', 'custom_a', 'custom_b'];

        $config = new MetricDisplayConfig(
            previewKeys: ['custom_b', 'disk_percent'],
            chartKeys: ['custom_a', 'load_1m'],
        );

        self::assertSame(['custom_b', 'disk_percent'], $service->selectPreviewKeys($available, $config));
        self::assertSame(['custom_a', 'load_1m'], $service->selectOverviewChartKeys($available, $config));

        // Falls konfigurierte Keys aktuell nicht mehr existieren -> Fallback auf Smart-Default
        $staleConfig = new MetricDisplayConfig(previewKeys: ['removed_key'], chartKeys: ['removed_key']);
        self::assertSame(['cpu_percent', 'memory_percent', 'disk_percent', 'load_1m'], $service->selectPreviewKeys($available, $staleConfig));
        self::assertSame(['cpu_percent', 'memory_percent', 'disk_percent', 'load_1m'], $service->selectOverviewChartKeys($available, $staleConfig));
    }

    public function testValidationEnforcesLimitsAndKeyPattern(): void
    {
        $service = new MetricDisplayConfigService();

        $valid = $service->validateAndNormalize(
            ['cpu_percent', 'memory_percent', 'disk_percent', 'load_1m'],
            ['cpu_percent', 'disk_percent'],
        );
        $encoded = $service->encode($valid);
        self::assertNotNull($encoded);
        $reparsed = $service->parse($encoded);
        self::assertSame($valid->previewKeys, $reparsed->previewKeys);
        self::assertSame($valid->chartKeys, $reparsed->chartKeys);
        self::assertNull($service->encode(new MetricDisplayConfig()));

        // > 4 Vorschau-Keys -> DeviceValidationException
        try {
            $service->validateAndNormalize(['a', 'b', 'c', 'd', 'e'], []);
            self::fail('Erwartete DeviceValidationException bei > 4 Vorschau-Metriken.');
        } catch (DeviceValidationException $e) {
            self::assertNotEmpty($e->getErrors());
        }

        // Ungültiger Schlüssel (Leerzeichen / HTML) -> DeviceValidationException
        try {
            $service->validateAndNormalize(['<script>'], []);
            self::fail('Erwartete DeviceValidationException bei ungültigem Metrik-Schlüssel.');
        } catch (DeviceValidationException $e) {
            self::assertNotEmpty($e->getErrors());
        }
    }
}
