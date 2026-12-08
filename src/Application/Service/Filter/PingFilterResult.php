<?php

declare(strict_types=1);

namespace App\Application\Service\Filter;

use App\Domain\Enum\PingSignalType;

/**
 * Deterministisches Ergebnis der Ping-Filter-Auswertung (`PingFilterService`).
 */
final readonly class PingFilterResult
{
    public const string REASON_PASSED = 'passed';
    public const string REASON_EXPLICIT_SIGNAL = 'explicit_signal';
    public const string REASON_ONLY_POST_REQUIRED = 'only_post_required';
    public const string REASON_SENDER_NOT_ALLOWED = 'sender_not_allowed';
    public const string REASON_KEYWORD_MATCH = 'keyword_match';
    public const string REASON_NO_KEYWORD_MATCHED = 'no_keyword_matched';

    public function __construct(
        public PingSignalType $signal,
        public string $reason,
        public ?string $matchedField = null,
        public ?string $matchedKeyword = null,
    ) {
    }

    public function isIgnored(): bool
    {
        return $this->signal === PingSignalType::Ignored;
    }
}
