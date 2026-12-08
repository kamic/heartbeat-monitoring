<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Entity\Device;
use App\Domain\Enum\NotificationEventType;
use DateTimeImmutable;
use DateTimeZone;

/**
 * Normalisierte, kanalunabhängige Alarmierungsnachricht für `NotificationChannelInterface` (ADR-10, T5.1).
 */
final readonly class NotificationMessage
{
    public DateTimeImmutable $occurredAt;

    /**
     * @param array<string, scalar|null> $context Strukturierte Zusatzfelder (z. B. für Discord Embeds / Slack Blocks / Webhook JSON)
     */
    public function __construct(
        public NotificationEventType $eventType,
        public string $title,
        public string $body,
        public ?Device $device = null,
        public ?string $deviceUrl = null,
        public array $context = [],
        ?DateTimeImmutable $occurredAt = null,
    ) {
        $this->occurredAt = ($occurredAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
