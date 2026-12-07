<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Zustellprotokoll ausgehender Alarmierungen (`notification_logs`, ADR-10).
 *
 * Fremdschlüssel auf `channel` und `device` nutzen `ON DELETE SET NULL`,
 * damit historische Versandnachweise nach Kanal-/Gerätelöschung erhalten bleiben.
 */
#[ORM\Entity]
#[ORM\Table(name: 'notification_logs')]
#[ORM\Index(name: 'idx_notification_logs_channel', columns: ['channel_id'])]
#[ORM\Index(name: 'idx_notification_logs_device', columns: ['device_id'])]
#[ORM\Index(name: 'idx_notification_logs_device_sent', columns: ['device_id', 'sent_at'])]
#[ORM\Index(name: 'idx_notification_logs_channel_sent', columns: ['channel_id', 'sent_at'])]
#[ORM\Index(name: 'idx_notification_logs_sent_at', columns: ['sent_at'])]
class NotificationLog
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: NotificationChannel::class)]
    #[ORM\JoinColumn(name: 'channel_id', referencedColumnName: 'id', nullable: true, onDelete: 'SET NULL')]
    private ?NotificationChannel $channel;

    #[ORM\ManyToOne(targetEntity: Device::class)]
    #[ORM\JoinColumn(name: 'device_id', referencedColumnName: 'id', nullable: true, onDelete: 'SET NULL')]
    private ?Device $device;

    #[ORM\Column(name: 'event_type', type: Types::STRING, length: 16, enumType: NotificationEventType::class)]
    private NotificationEventType $eventType;

    #[ORM\Column(name: 'status', type: Types::STRING, length: 24, enumType: NotificationDeliveryStatus::class)]
    private NotificationDeliveryStatus $status;

    #[ORM\Column(name: 'error_message', type: Types::STRING, length: 500, nullable: true)]
    private ?string $errorMessage;

    #[ORM\Column(name: 'sent_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $sentAt;

    public function __construct(
        ?NotificationChannel $channel,
        ?Device $device,
        NotificationEventType $eventType,
        NotificationDeliveryStatus $status,
        ?string $errorMessage = null,
        ?DateTimeImmutable $sentAt = null,
    ) {
        $this->channel = $channel;
        $this->device = $device;
        $this->eventType = $eventType;
        $this->status = $status;
        $this->errorMessage = $errorMessage;
        $this->sentAt = $sentAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getChannel(): ?NotificationChannel
    {
        return $this->channel;
    }

    public function getDevice(): ?Device
    {
        return $this->device;
    }

    public function getEventType(): NotificationEventType
    {
        return $this->eventType;
    }

    public function getStatus(): NotificationDeliveryStatus
    {
        return $this->status;
    }

    public function getErrorMessage(): ?string
    {
        return $this->errorMessage;
    }

    public function getSentAt(): DateTimeImmutable
    {
        return $this->sentAt;
    }
}
