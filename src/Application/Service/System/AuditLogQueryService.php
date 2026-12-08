<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Application\Security\AuthorizationService;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Schreibgeschützter Abfrage-Service für das Sicherheits-Audit-Log (`audit_logs`, T6.5 / ASVS V8.2.1, V16.4.1).
 *
 * Bietet ausschließlich Lesezugriff (Paginierung & Filterung) für Administratoren;
 * Bearbeiten oder Löschen einzelner Audit-Einträge ist systemseitig ausgeschlossen.
 */
final readonly class AuditLogQueryService
{
    public const int DEFAULT_PER_PAGE = 50;
    public const int MAX_PER_PAGE = 100;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private AuthorizationService $authorizationService,
    ) {
    }

    /**
     * Liefert eine paginierte, gefilterte Übersicht der Audit-Log-Einträge für Administratoren.
     *
     * @return array{
     *     items: list<array{
     *         id: int|null,
     *         occurred_at: \DateTimeImmutable,
     *         event_type: string,
     *         severity: string,
     *         actor_user_id: int|null,
     *         actor_label: string,
     *         ip_address: string|null,
     *         target_type: string|null,
     *         target_id: string|null,
     *         details_pretty: string|null
     *     }>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{severity: string, event: string, actor_id: int|null},
     *     actors: list<array{id: int, username: string}>
     * }
     */
    public function queryForAdmin(
        User $actor,
        int $page = 1,
        ?string $severityFilter = null,
        ?string $eventFilter = null,
        ?int $actorUserIdFilter = null,
        int $perPage = self::DEFAULT_PER_PAGE,
        ?string $ipAddress = null,
    ): array {
        $this->authorizationService->assertAdmin($actor, 'admin.audit_log.view', $ipAddress);

        $cleanPage = max(1, $page);
        $cleanPerPage = max(10, min(self::MAX_PER_PAGE, $perPage));
        $severityEnum = $severityFilter !== null ? AuditSeverity::tryFrom(strtolower(trim($severityFilter))) : null;
        $cleanEvent = $eventFilter !== null ? mb_substr(trim($eventFilter), 0, 64, 'UTF-8') : '';
        $cleanActorId = ($actorUserIdFilter !== null && $actorUserIdFilter > 0) ? $actorUserIdFilter : null;

        $countQb = $this->entityManager->createQueryBuilder()
            ->select('COUNT(a.id)')
            ->from(AuditLog::class, 'a');

        $listQb = $this->entityManager->createQueryBuilder()
            ->select('a')
            ->from(AuditLog::class, 'a')
            ->orderBy('a.occurredAt', 'DESC')
            ->addOrderBy('a.id', 'DESC');

        if ($severityEnum instanceof AuditSeverity) {
            $countQb->andWhere('a.severity = :severity')->setParameter('severity', $severityEnum);
            $listQb->andWhere('a.severity = :severity')->setParameter('severity', $severityEnum);
        }

        if ($cleanEvent !== '') {
            $escapedLike = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], strtolower($cleanEvent)) . '%';
            $countQb->andWhere('LOWER(a.eventType) LIKE :eventLike')->setParameter('eventLike', $escapedLike);
            $listQb->andWhere('LOWER(a.eventType) LIKE :eventLike')->setParameter('eventLike', $escapedLike);
        }

        if ($cleanActorId !== null) {
            $countQb->andWhere('a.actorUserId = :actorId')->setParameter('actorId', $cleanActorId);
            $listQb->andWhere('a.actorUserId = :actorId')->setParameter('actorId', $cleanActorId);
        }

        $total = (int) $countQb->getQuery()->getSingleScalarResult();
        $totalPages = max(1, (int) ceil($total / $cleanPerPage));
        if ($cleanPage > $totalPages) {
            $cleanPage = $totalPages;
        }

        /** @var list<AuditLog> $logs */
        $logs = $listQb
            ->setFirstResult(($cleanPage - 1) * $cleanPerPage)
            ->setMaxResults($cleanPerPage)
            ->getQuery()
            ->getResult();

        /** @var list<User> $allUsers */
        $allUsers = $this->entityManager->getRepository(User::class)->findBy([], ['username' => 'ASC']);
        /** @var array<int, string> $usernameById */
        $usernameById = [];
        $actors = [];
        foreach ($allUsers as $u) {
            $uid = $u->getId();
            if ($uid !== null) {
                $usernameById[$uid] = $u->getUsername();
                $actors[] = ['id' => $uid, 'username' => $u->getUsername()];
            }
        }

        $items = [];
        foreach ($logs as $log) {
            $uid = $log->getActorUserId();
            $actorLabel = match (true) {
                $uid === null => 'System',
                isset($usernameById[$uid]) => $usernameById[$uid],
                default => sprintf('#%d (gelöscht)', $uid),
            };

            $items[] = [
                'id' => $log->getId(),
                'occurred_at' => $log->getOccurredAt(),
                'event_type' => $log->getEventType(),
                'severity' => $log->getSeverity()->value,
                'actor_user_id' => $uid,
                'actor_label' => $actorLabel,
                'ip_address' => $log->getIpAddress(),
                'target_type' => $log->getTargetType(),
                'target_id' => $log->getTargetId(),
                'details_pretty' => $this->formatDetails($log->getDetailsJson()),
            ];
        }

        return [
            'items' => $items,
            'total' => $total,
            'page' => $cleanPage,
            'per_page' => $cleanPerPage,
            'total_pages' => $totalPages,
            'filters' => [
                'severity' => $severityEnum instanceof AuditSeverity ? $severityEnum->value : '',
                'event' => $cleanEvent,
                'actor_id' => $cleanActorId,
            ],
            'actors' => $actors,
        ];
    }

    private function formatDetails(?string $detailsJson): ?string
    {
        if ($detailsJson === null || trim($detailsJson) === '') {
            return null;
        }

        /** @var mixed $decoded */
        $decoded = json_decode($detailsJson, true);
        if (!is_array($decoded)) {
            return mb_substr($detailsJson, 0, 500, 'UTF-8');
        }

        $encoded = json_encode($decoded, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? mb_substr($encoded, 0, 500, 'UTF-8') : null;
    }
}
