<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Infrastructure\Mail\ImapClientException;
use App\Infrastructure\Mail\ImapClientInterface;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\ImapMessage;

/**
 * Deterministisches Test-Double für `ImapClientInterface` (T4.6).
 */
final class FakeImapClient implements ImapClientInterface
{
    public bool $connected = false;
    public bool $disconnected = false;
    public int $requestedLimit = 0;

    /** @var list<string> */
    public array $seenUids = [];

    /**
     * @param list<ImapMessage> $messages
     */
    public function __construct(
        private readonly array $messages = [],
        private readonly ?ImapClientException $connectException = null,
    ) {
    }

    public function connect(ImapConnectionConfig $config): void
    {
        if ($this->connectException instanceof ImapClientException) {
            throw $this->connectException;
        }

        $this->connected = true;
    }

    public function fetchUnseenMessages(int $limit, float $deadlineTimestamp): array
    {
        $this->requestedLimit = $limit;

        return $this->messages;
    }

    public function markAsSeen(string $uid): void
    {
        $this->seenUids[] = $uid;
    }

    public function disconnect(): void
    {
        $this->disconnected = true;
    }
}
