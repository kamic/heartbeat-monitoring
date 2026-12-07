<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

/**
 * Gesamtergebnis der Umgebungsprüfung (PHP-Version, Extensions, DB, Master-Key, Pfade).
 */
final readonly class EnvironmentCheckReport
{
    /**
     * @param list<EnvironmentCheckItem> $items
     */
    public function __construct(
        public array $items,
    ) {
    }

    public function allRequiredPassed(): bool
    {
        foreach ($this->items as $item) {
            if ($item->required && !$item->passed) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<string>
     */
    public function getFailedRequiredLabels(): array
    {
        $failed = [];
        foreach ($this->items as $item) {
            if ($item->required && !$item->passed) {
                $failed[] = $item->label . ': ' . $item->details;
            }
        }

        return $failed;
    }
}
