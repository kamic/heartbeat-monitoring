<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

use App\Application\Service\Device\DeviceService;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Domain\Entity\Device;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Periodische Fälligkeitsprüfung aller überwachten Geräte (ADR-11, T5.4).
 *
 * Umgesetzte Anforderungen & OWASP ASVS 5.0.0:
 * - Prüft `next_due_at <= now` (Grace Time ist bereits in `next_due_at` eingerechnet)
 * - Respektiert Geräte- und Standort-Pause-/Wartungsmodi inkl. automatischer Beendigung abgelaufener Pausen
 * - Atomare Status-Aktualisierung je Gerät (ASVS V2.3.3) vor dem Versand von `DOWN`-Alarmen
 * - Löst periodische Wiederholungs-Erinnerungen (`Reminder`) für anhaltend gestörte Geräte aus
 * - Graceful Degradation (ASVS V16.5.2): Fehler bei einzelnen Benachrichtigungen blockieren keine anderen Geräte
 */
final readonly class CheckEvaluatorService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private DeviceService $deviceService,
        private NotificationDispatcher $notificationDispatcher,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
    ) {
    }

    public function evaluate(?DateTimeImmutable $now = null): CheckEvaluationResult
    {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        /** @var list<Device> $devices */
        $devices = $this->entityManager->createQueryBuilder()
            ->select('d', 'l')
            ->from(Device::class, 'd')
            ->join('d.location', 'l')
            ->orderBy('d.id', 'ASC')
            ->getQuery()
            ->getResult();

        $checkedDevices = 0;
        $markedDown = 0;
        $pausedSkipped = 0;
        $newSkipped = 0;
        $remindersSent = 0;
        $notificationsSent = 0;
        $errors = 0;
        /** @var list<int> $markedDownDeviceIds */
        $markedDownDeviceIds = [];

        foreach ($devices as $device) {
            $checkedDevices++;

            // Abgelaufene zeitliche Pausen sauber zurücksetzen
            $this->clearExpiredPauses($device, $utcNow);

            // Effektiv pausierte Geräte (eigenes Pause-Flag oder Standort-Pause) lösen niemals Alarme aus
            if ($this->deviceService->isEffectivelyPaused($device, $utcNow)) {
                $pausedSkipped++;
                continue;
            }

            $currentStatus = $device->getStatus();

            // Noch nie gepingte Geräte (`New` ohne `next_due_at`) bleiben unalarmiert
            $nextDueAt = $device->getNextDueAt();
            if ($currentStatus === DeviceStatus::New && $nextDueAt === null) {
                $newSkipped++;
                continue;
            }

            // Fall 1: Gerät ist bereits `DOWN` -> ggf. Wiederholungs-Erinnerung senden
            if ($currentStatus === DeviceStatus::Down) {
                [$remSent, $remErr] = $this->triggerReminder($device, $utcNow);
                $remindersSent += $remSent;
                $notificationsSent += $remSent;
                $errors += $remErr;
                continue;
            }

            // Fall 2: Gerät ist überfällig (`next_due_at <= now`, inkl. Grace Time) -> atomar auf `DOWN` setzen
            if ($nextDueAt !== null && $nextDueAt->setTimezone(new DateTimeZone('UTC')) <= $utcNow) {
                $deviceId = $device->getId();
                if ($deviceId === null) {
                    continue;
                }

                $overdueSeconds = max(0, $utcNow->getTimestamp() - $nextDueAt->setTimezone(new DateTimeZone('UTC'))->getTimestamp());
                $previousStatus = $currentStatus;
                $nowStr = $utcNow->format('Y-m-d H:i:s');

                // Atomares bedingtes DB-Update verhindert TOCTOU-Race mit gleichzeitigem Heartbeat-Eingang (ASVS V2.3.3).
                $affectedRows = $this->entityManager->getConnection()->executeStatement(
                    'UPDATE devices
                     SET status = :down,
                         last_status_change_at = :now,
                         last_alert_at = :now,
                         updated_at = :now
                     WHERE id = :id
                       AND status != :down
                       AND is_paused = 0
                       AND next_due_at IS NOT NULL
                       AND next_due_at <= :now',
                    [
                        'down' => DeviceStatus::Down->value,
                        'now' => $nowStr,
                        'id' => $deviceId,
                    ],
                );

                if ($affectedRows !== 1) {
                    continue;
                }

                $this->entityManager->refresh($device);

                $markedDown++;
                $markedDownDeviceIds[] = $deviceId;

                $this->auditLogger->log(
                    eventType: 'device.marked_down',
                    severity: AuditSeverity::Warning,
                    actorUserId: null,
                    ipAddress: null,
                    targetType: 'device',
                    targetId: $device->getId() !== null ? (string) $device->getId() : null,
                    details: [
                        'previous_status' => $previousStatus->value,
                        'overdue_seconds' => $overdueSeconds,
                    ],
                    occurredAt: $utcNow,
                );

                $reason = sprintf(
                    'Kein rechtzeitiger Heartbeat eingegangen (fällig seit %s UTC inkl. Grace Time).',
                    $nextDueAt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
                );

                try {
                    $summary = $this->notificationDispatcher->dispatchDeviceEvent(
                        device: $device,
                        eventType: NotificationEventType::Down,
                        reason: $reason,
                        metricSummaries: [],
                        now: $utcNow,
                    );
                    $notificationsSent += $summary->sentCount + $summary->fallbackSentCount;
                } catch (Throwable $exception) {
                    $errors++;
                    $this->logger->error('evaluator.down_notification_failed', [
                        'device_id' => $device->getId(),
                        'error_class' => $exception::class,
                    ]);
                }

                continue;
            }

            // Fall 3: Gerät ist noch nicht überfällig, aber im `WARNING`-Zustand -> ggf. Reminder senden
            if ($currentStatus === DeviceStatus::Warning) {
                [$remSent, $remErr] = $this->triggerReminder($device, $utcNow);
                $remindersSent += $remSent;
                $notificationsSent += $remSent;
                $errors += $remErr;
                continue;
            }

            // Fall 4: Status war explizit `Paused`, Pause ist aber beendet und Gerät ist nicht überfällig
            if ($currentStatus === DeviceStatus::Paused) {
                $restoredStatus = $device->getLastPingAt() !== null ? DeviceStatus::Up : DeviceStatus::New;
                $device->updateStatus($restoredStatus, $utcNow);
                $this->entityManager->flush();
            }
        }

        return new CheckEvaluationResult(
            checkedDevices: $checkedDevices,
            markedDown: $markedDown,
            pausedSkipped: $pausedSkipped,
            newSkipped: $newSkipped,
            remindersSent: $remindersSent,
            notificationsSent: $notificationsSent,
            errors: $errors,
            markedDownDeviceIds: $markedDownDeviceIds,
        );
    }

    private function clearExpiredPauses(Device $device, DateTimeImmutable $utcNow): void
    {
        $changed = false;

        $location = $device->getLocation();
        if ($location->isPaused()) {
            $locUntil = $location->getPausedUntil();
            if ($locUntil !== null && $locUntil->setTimezone(new DateTimeZone('UTC')) <= $utcNow) {
                $location->setPause(false, null, $utcNow);
                $changed = true;
            }
        }

        if ($device->isPaused()) {
            $devUntil = $device->getPausedUntil();
            if ($devUntil !== null && $devUntil->setTimezone(new DateTimeZone('UTC')) <= $utcNow) {
                $device->setPause(false, null, $utcNow);
                $changed = true;
            }
        }

        if ($changed) {
            if (!$this->deviceService->isEffectivelyPaused($device, $utcNow)) {
                $this->deviceService->refreshNextDueAtAfterResume($device, $utcNow);
            }
            $this->entityManager->flush();
        }
    }

    /**
     * @return array{0: int, 1: int} [sentCount, errorCount]
     */
    private function triggerReminder(Device $device, DateTimeImmutable $utcNow): array
    {
        try {
            $summary = $this->notificationDispatcher->dispatchRemindersForDevice($device, $utcNow);
            $delivered = $summary->sentCount + $summary->fallbackSentCount;
            if ($delivered > 0) {
                $device->setLastAlertAt($utcNow);
                $this->entityManager->flush();
            }

            return [$delivered, 0];
        } catch (Throwable $exception) {
            $this->logger->error('evaluator.reminder_notification_failed', [
                'device_id' => $device->getId(),
                'error_class' => $exception::class,
            ]);

            return [0, 1];
        }
    }
}
