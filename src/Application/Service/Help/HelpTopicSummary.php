<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

/**
 * Zusammenfassung eines Hilfethemas für Übersicht und Seitennavigation (T6.6).
 */
final readonly class HelpTopicSummary
{
    public function __construct(
        public string $slug,
        public string $title,
        public string $shortTitle,
        public string $summary,
        public string $icon,
    ) {
    }
}
