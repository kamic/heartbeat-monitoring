<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

/**
 * View-DTO für eine einzelne Hilfeseite (`/help/{section}`, T6.6).
 */
final readonly class HelpSectionData
{
    /**
     * @param list<HelpTopicSummary>         $topics
     * @param list<HelpEndpointStatus>       $endpointStatuses
     * @param array<string, string>          $urls
     * @param array<string, HelpCodeSnippet> $snippets
     * @param array<string, int|string>      $limits
     */
    public function __construct(
        public string $appName,
        public HelpTopicSummary $topic,
        public array $topics,
        public ?HelpTopicSummary $previousTopic,
        public ?HelpTopicSummary $nextTopic,
        public string $pingBaseUrl,
        public string $uiBaseUrl,
        public bool $singleHostMode,
        public bool $isAdmin,
        public array $endpointStatuses,
        public array $urls,
        public array $snippets,
        public array $limits,
    ) {
    }
}
