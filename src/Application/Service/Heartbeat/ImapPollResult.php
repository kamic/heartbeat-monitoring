<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

/**
 * Strukturiertes Ergebnis eines IMAP-Abrufzyklus (`ImapPollingService::poll()`, T4.6).
 */
final readonly class ImapPollResult
{
    public const string STATUS_DISABLED = 'disabled';
    public const string STATUS_NOT_CONFIGURED = 'not_configured';
    public const string STATUS_OK = 'ok';
    public const string STATUS_TIMEOUT = 'timeout';
    public const string STATUS_ERROR = 'error';

    public function __construct(
        public string $status,
        public int $fetchedCount = 0,
        public int $processedCount = 0,
        public int $ignoredCount = 0,
        public int $unmatchedCount = 0,
        public int $errorCount = 0,
        public int $durationMs = 0,
        public ?string $errorMessage = null,
    ) {
    }
}
