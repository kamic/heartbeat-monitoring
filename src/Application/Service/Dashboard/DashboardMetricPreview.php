<?php

declare(strict_types=1);

namespace App\Application\Service\Dashboard;

/**
 * Kompakte Vorschau einer einzelnen zuletzt gemeldeten Gerätemetrik (T6.2).
 */
final readonly class DashboardMetricPreview
{
    public function __construct(
        public string $key,
        public string $displayValue,
        public ?string $unit,
    ) {
    }
}
