<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

/**
 * View-DTO für die Hilfe-Übersichtsseite (`/help`, T6.6).
 */
final readonly class HelpOverviewData
{
    /**
     * @param list<HelpTopicSummary>   $topics
     * @param list<HelpEndpointStatus> $endpointStatuses
     */
    public function __construct(
        public string $appName,
        public string $pingBaseUrl,
        public string $uiBaseUrl,
        public bool $singleHostMode,
        public bool $isAdmin,
        public array $topics,
        public array $endpointStatuses,
    ) {
    }
}
