<?php

declare(strict_types=1);

namespace App\Domain\Entity;

use App\Domain\Enum\AuditSeverity;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Unveränderliches Sicherheits-Audit-Protokoll (`audit_logs`, OWASP ASVS V16.2–V16.4).
 *
 * `actorUserId` ist bewusst kein kaskadierender Fremdschlüssel, damit Audit-Spuren
 * auch nach dem Entfernen eines Benutzerkontos vollständig erhalten bleiben.
 */
#[ORM\Entity]
#[ORM\Table(name: 'audit_logs')]
#[ORM\Index(name: 'idx_audit_logs_occurred_at', columns: ['occurred_at'])]
#[ORM\Index(name: 'idx_audit_logs_event_type', columns: ['event_type'])]
#[ORM\Index(name: 'idx_audit_logs_actor_user_id', columns: ['actor_user_id'])]
class AuditLog
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(name: 'id', type: Types::INTEGER)]
    /** @phpstan-ignore property.unusedType (von Doctrine ORM per Reflection gesetzt) */
    private ?int $id = null;

    #[ORM\Column(name: 'occurred_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $occurredAt;

    #[ORM\Column(name: 'event_type', type: Types::STRING, length: 64)]
    private string $eventType;

    #[ORM\Column(name: 'severity', type: Types::STRING, length: 16, enumType: AuditSeverity::class)]
    private AuditSeverity $severity;

    #[ORM\Column(name: 'actor_user_id', type: Types::INTEGER, nullable: true)]
    private ?int $actorUserId;

    #[ORM\Column(name: 'ip_address', type: Types::STRING, length: 45, nullable: true)]
    private ?string $ipAddress;

    #[ORM\Column(name: 'target_type', type: Types::STRING, length: 64, nullable: true)]
    private ?string $targetType;

    #[ORM\Column(name: 'target_id', type: Types::STRING, length: 64, nullable: true)]
    private ?string $targetId;

    #[ORM\Column(name: 'details_json', type: Types::TEXT, nullable: true)]
    private ?string $detailsJson;

    public function __construct(
        string $eventType,
        AuditSeverity $severity = AuditSeverity::Info,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        ?string $targetType = null,
        ?string $targetId = null,
        ?string $detailsJson = null,
        ?DateTimeImmutable $occurredAt = null,
    ) {
        $this->occurredAt = $occurredAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $this->eventType = $eventType;
        $this->severity = $severity;
        $this->actorUserId = $actorUserId;
        $this->ipAddress = $ipAddress;
        $this->targetType = $targetType;
        $this->targetId = $targetId;
        $this->detailsJson = $detailsJson;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getOccurredAt(): DateTimeImmutable
    {
        return $this->occurredAt;
    }

    public function getEventType(): string
    {
        return $this->eventType;
    }

    public function getSeverity(): AuditSeverity
    {
        return $this->severity;
    }

    public function getActorUserId(): ?int
    {
        return $this->actorUserId;
    }

    public function getIpAddress(): ?string
    {
        return $this->ipAddress;
    }

    public function getTargetType(): ?string
    {
        return $this->targetType;
    }

    public function getTargetId(): ?string
    {
        return $this->targetId;
    }

    public function getDetailsJson(): ?string
    {
        return $this->detailsJson;
    }
}
