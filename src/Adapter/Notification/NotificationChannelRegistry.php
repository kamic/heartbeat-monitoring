<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use InvalidArgumentException;

/**
 * Zentrale Registry für alle modularen Benachrichtigungs-Adapter (ADR-10, T5.1).
 */
final class NotificationChannelRegistry
{
    /** @var array<string, NotificationChannelInterface> */
    private array $adapters = [];

    /**
     * @param iterable<NotificationChannelInterface> $adapters
     */
    public function __construct(iterable $adapters = [])
    {
        foreach ($adapters as $adapter) {
            $this->register($adapter);
        }
    }

    public function register(NotificationChannelInterface $adapter): void
    {
        $typeKey = $adapter->getType()->value;
        if (isset($this->adapters[$typeKey])) {
            throw new InvalidArgumentException(sprintf('Benachrichtigungs-Adapter "%s" ist bereits registriert.', $typeKey));
        }

        $this->adapters[$typeKey] = $adapter;
    }

    /**
     * Ersetzt gezielt einen registrierten Adapter (z. B. für deterministische Integrationstests mit Mock-Adaptern).
     */
    public function replace(NotificationChannelInterface $adapter): void
    {
        $this->adapters[$adapter->getType()->value] = $adapter;
    }

    public function has(NotificationChannelType $type): bool
    {
        return isset($this->adapters[$type->value]);
    }

    public function get(NotificationChannelType $type): ?NotificationChannelInterface
    {
        return $this->adapters[$type->value] ?? null;
    }

    /**
     * @return list<NotificationChannelInterface>
     */
    public function getAll(): array
    {
        return array_values($this->adapters);
    }

    /**
     * Liefert eine Übersicht aller bekannten Kanal-Typen für das Benutzer-UI.
     *
     * @return list<array{type: string, label: string, description: string, is_registered: bool, is_fallback_capable: bool}>
     */
    public function getOverview(): array
    {
        $result = [];
        foreach (NotificationChannelType::cases() as $type) {
            $adapter = $this->adapters[$type->value] ?? null;
            $result[] = [
                'type' => $type->value,
                'label' => $adapter instanceof NotificationChannelInterface ? $adapter->getLabel() : $type->value,
                'description' => $adapter instanceof NotificationChannelInterface ? $adapter->getDescription() : '',
                'is_registered' => $adapter instanceof NotificationChannelInterface,
                'is_fallback_capable' => $adapter instanceof NotificationChannelInterface && $adapter->isFallbackCapable(),
            ];
        }

        return $result;
    }
}
