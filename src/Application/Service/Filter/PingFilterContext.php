<?php

declare(strict_types=1);

namespace App\Application\Service\Filter;

use App\Domain\Enum\PingSignalType;

/**
 * Eingabe-Kontext eines eingehenden Pings (HTTP, Webhook oder E-Mail) für `PingFilterService`.
 */
final readonly class PingFilterContext
{
    public function __construct(
        public PingSignalType $requestedSignal = PingSignalType::Success,
        public ?string $httpMethod = null,
        public ?string $subject = null,
        public ?string $body = null,
        public ?string $senderEmail = null,
        public bool $isEmail = false,
    ) {
    }
}
