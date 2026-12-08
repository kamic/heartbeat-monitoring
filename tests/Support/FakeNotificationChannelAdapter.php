<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Adapter\Notification\NotificationChannelInterface;
use App\Adapter\Notification\NotificationDeliveryException;
use App\Adapter\Notification\NotificationMessage;
use App\Domain\Enum\NotificationChannelType;

/**
 * Deterministisches Test-Double für `NotificationChannelInterface` (T5.1).
 */
final class FakeNotificationChannelAdapter implements NotificationChannelInterface
{
    /** @var list<array{config: array<string, mixed>, message: NotificationMessage}> */
    public array $sent = [];

    public ?string $failWithMessage = null;

    public function __construct(
        private readonly NotificationChannelType $type,
        private readonly bool $fallbackCapable = false,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return $this->type;
    }

    public function getLabel(): string
    {
        return 'Fake ' . $this->type->value;
    }

    public function getDescription(): string
    {
        return 'Test-Adapter';
    }

    public function isFallbackCapable(): bool
    {
        return $this->fallbackCapable;
    }

    public function validateConfig(array $config): array
    {
        return $config;
    }

    public function send(array $decryptedConfig, NotificationMessage $message): void
    {
        if ($this->failWithMessage !== null) {
            throw new NotificationDeliveryException($this->failWithMessage);
        }

        $this->sent[] = [
            'config' => $decryptedConfig,
            'message' => $message,
        ];
    }
}
