<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use App\Domain\Enum\CloudBackupProvider;

/**
 * Registry aller verfügbaren Cloud-Backup-Speicheradapter (E-017).
 */
final readonly class CloudBackupAdapterRegistry
{
    /** @var array<string, CloudBackupStorageAdapterInterface> */
    private array $adapters;

    /**
     * @param iterable<CloudBackupStorageAdapterInterface> $adapters
     */
    public function __construct(iterable $adapters)
    {
        $map = [];
        foreach ($adapters as $adapter) {
            $map[$adapter->getProvider()->value] = $adapter;
        }
        $this->adapters = $map;
    }

    public function get(CloudBackupProvider $provider): CloudBackupStorageAdapterInterface
    {
        if (!isset($this->adapters[$provider->value])) {
            throw new CloudBackupException('Kein Speicheradapter für Provider registriert: ' . $provider->value);
        }

        return $this->adapters[$provider->value];
    }
}
