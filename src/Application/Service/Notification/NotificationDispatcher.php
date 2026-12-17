<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use App\Adapter\Notification\NotificationChannelInterface;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Adapter\Notification\NotificationMessage;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Heartbeat\HeartbeatStatusTransitionEvent;
use App\Application\Service\Heartbeat\HeartbeatTransitionListenerInterface;
use App\Application\Service\System\SystemTimestampFormatter;
use App\Domain\Entity\Device;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Zentraler Alarmierungs-Dispatcher (ADR-10, T5.1).
 *
 * Umgesetzte Funktionen & Sicherheitsgarantien (OWASP ASVS 5.0.0 V2.3.2, V8.2.2, V16.5.2):
 * - Implementiert `HeartbeatTransitionListenerInterface` für direkte Status-Übergangs-Benachrichtigungen
 * - Filterung nach Benutzer-Berechtigung (IDOR-Schutz: Viewer erhalten niemals Alarme fremder Standorte),
 *   Kanal-Event-Flags (`notify_on_down`/`warning`/`up`) und Kanal-Scope (`all`/`locations`/`devices`)
 * - Benutzerspezifische Ruhezeiten (Quiet Hours inkl. Zeitzone & Mitternacht-Übergang z. B. 22:00–07:00)
 * - Wiederholungs-Timer (`repeat_interval_minutes`) auf Basis der `notification_logs`-Historie
 * - Automatischer E-Mail-Fallback bei Push-Kanal-Ausfall (dedizierter Fallback-Kanal oder Konto-E-Mail)
 * - Vollständige Protokollierung in `notification_logs` (`sent`, `failed`, `suppressed_quiet`, `fallback_sent`)
 * - Interaktiver Test-Versand (`sendTestNotification`, umgeht Quiet Hours) & Admin-Alarme (für T5.6 CVEs)
 */
final readonly class NotificationDispatcher implements HeartbeatTransitionListenerInterface
{
    private const int MAX_ERROR_MESSAGE_LENGTH = 500;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private NotificationChannelRegistry $channelRegistry,
        private NotificationChannelService $channelService,
        private QuietHoursEvaluator $quietHoursEvaluator,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        private ?SystemTimestampFormatter $timestampFormatter = null,
    ) {
    }

    public function onStatusTransition(HeartbeatStatusTransitionEvent $event): void
    {
        $eventType = match ($event->newStatus) {
            DeviceStatus::Down => NotificationEventType::Down,
            DeviceStatus::Warning => NotificationEventType::Warning,
            DeviceStatus::Up => $event->isRecovery ? NotificationEventType::Up : null,
            default => null,
        };

        if (!$eventType instanceof NotificationEventType) {
            return;
        }

        $metricSummaries = array_map(
            static fn ($match): string => $match->summary,
            $event->metricMatches,
        );

        $this->dispatchDeviceEvent(
            device: $event->device,
            eventType: $eventType,
            reason: $event->reason,
            metricSummaries: $metricSummaries,
            now: $event->occurredAt,
        );
    }

    /**
     * Versendet eine gerätebezogene Benachrichtigung (`DOWN`, `WARNING`, `UP`) an alle passenden Kanäle.
     *
     * @param list<string> $metricSummaries
     */
    public function dispatchDeviceEvent(
        Device $device,
        NotificationEventType $eventType,
        string $reason = '',
        array $metricSummaries = [],
        ?DateTimeImmutable $now = null,
    ): NotificationDispatchSummary {
        $utcNow = $this->toUtc($now);
        $channels = $this->findAllEnabledChannels();

        $message = $this->buildDeviceMessage($device, $eventType, $reason, $metricSummaries, $utcNow);

        return $this->dispatchAcrossChannels($channels, $device, $eventType, $message, $utcNow, isReminder: false);
    }

    /**
     * Prüft und versendet fällige Wiederholungs-Alarme (`Reminder`) für ein derzeit gestörtes Gerät (`DOWN`/`WARNING`).
     */
    public function dispatchRemindersForDevice(
        Device $device,
        ?DateTimeImmutable $now = null,
    ): NotificationDispatchSummary {
        $status = $device->getStatus();
        if ($status !== DeviceStatus::Down && $status !== DeviceStatus::Warning) {
            return new NotificationDispatchSummary();
        }

        $utcNow = $this->toUtc($now);
        $channels = $this->findAllEnabledChannels();
        $reason = $status === DeviceStatus::Down
            ? 'Gerät weiterhin ausgefallen (Erinnerung).'
            : 'Gerät weiterhin im Warnzustand (Erinnerung).';
        $message = $this->buildDeviceMessage($device, NotificationEventType::Reminder, $reason, [], $utcNow);

        return $this->dispatchAcrossChannels($channels, $device, NotificationEventType::Reminder, $message, $utcNow, isReminder: true);
    }

    /**
     * Versendet eine Admin-exklusive Benachrichtigung (z. B. sofortiger CVE-Alarm in T5.6).
     *
     * @param array<string, scalar|null> $context
     */
    public function dispatchAdminAlert(
        NotificationEventType $eventType,
        string $title,
        string $body,
        array $context = [],
        ?DateTimeImmutable $now = null,
    ): NotificationDispatchSummary {
        $utcNow = $this->toUtc($now);
        $channels = $this->findAllEnabledChannels(onlyAdmins: true);
        $message = new NotificationMessage(
            eventType: $eventType,
            title: $title,
            body: $body,
            device: null,
            deviceUrl: null,
            context: $context,
            occurredAt: $utcNow,
        );

        return $this->dispatchAcrossChannels($channels, null, $eventType, $message, $utcNow, isReminder: false);
    }

    /**
     * Sendet eine interaktive Test-Benachrichtigung über genau einen Kanal des Benutzers (umgeht Quiet Hours).
     */
    public function sendTestNotification(
        User $actor,
        NotificationChannel $channel,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): NotificationLog {
        $this->authorizationService->assertCanManageNotificationChannel($actor, $channel, $ipAddress);

        $utcNow = $this->toUtc($now);
        $message = new NotificationMessage(
            eventType: NotificationEventType::Test,
            title: '[TEST] Heartbeat Monitoring – Testbenachrichtigung',
            body: sprintf(
                "Dies ist eine Testbenachrichtigung für den Kanal \"%s\" (%s).\nZeitpunkt: %s",
                $channel->getLabel(),
                $channel->getType()->value,
                $this->formatTimestampForText($utcNow),
            ),
            device: null,
            context: ['channel_label' => $channel->getLabel(), 'channel_type' => $channel->getType()->value],
            occurredAt: $utcNow,
        );

        $errorMessage = null;
        $status = NotificationDeliveryStatus::Sent;

        try {
            $adapter = $this->channelRegistry->get($channel->getType());
            if (!$adapter instanceof NotificationChannelInterface) {
                throw new \RuntimeException(sprintf('Kein Adapter für Kanal-Typ "%s" registriert.', $channel->getType()->value));
            }
            $config = $this->channelService->decryptConfig($channel);
            $adapter->send($config, $message);
            $channel->setLastError(null, $utcNow);
        } catch (Throwable $exception) {
            $status = NotificationDeliveryStatus::Failed;
            $errorMessage = $this->sanitizeErrorMessage($exception->getMessage());
            $channel->setLastError($errorMessage, $utcNow);
        }

        $log = new NotificationLog(
            channel: $channel,
            device: null,
            eventType: NotificationEventType::Test,
            status: $status,
            errorMessage: $errorMessage,
            sentAt: $utcNow,
        );
        $this->entityManager->persist($log);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'notification_channel.tested',
            severity: $status === NotificationDeliveryStatus::Sent ? AuditSeverity::Info : AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'notification_channel',
            targetId: $channel->getId() !== null ? (string) $channel->getId() : null,
            details: [
                'type' => $channel->getType()->value,
                'status' => $status->value,
            ],
            occurredAt: $utcNow,
        );

        return $log;
    }

    /**
     * @param list<NotificationChannel> $channels
     */
    private function dispatchAcrossChannels(
        array $channels,
        ?Device $device,
        NotificationEventType $eventType,
        NotificationMessage $message,
        DateTimeImmutable $utcNow,
        bool $isReminder,
    ): NotificationDispatchSummary {
        $sentCount = 0;
        $fallbackSentCount = 0;
        $suppressedQuietCount = 0;
        $failedCount = 0;
        $skippedCount = 0;

        // Indizierung der E-Mail-Fallback-Kanäle je Benutzer-ID
        /** @var array<int, NotificationChannel> $fallbackEmailByUser */
        $fallbackEmailByUser = [];
        foreach ($channels as $ch) {
            $uid = $ch->getUser()->getId();
            if ($uid !== null && $ch->getType() === NotificationChannelType::Email && $ch->isFallbackEmail() && !isset($fallbackEmailByUser[$uid])) {
                $fallbackEmailByUser[$uid] = $ch;
            }
        }

        /** @var array<int, bool> $emailAlreadySentForUser */
        $emailAlreadySentForUser = [];

        foreach ($channels as $channel) {
            $user = $channel->getUser();
            $userId = $user->getId();
            if ($userId === null || !$user->isActive()) {
                $skippedCount++;
                continue;
            }

            // IDOR-Schutz: Viewer dürfen niemals Alarme für nicht zugewiesene Standorte/Geräte erhalten (ASVS V8.2.2)
            if ($device instanceof Device && !$this->authorizationService->canViewDevice($user, $device)) {
                $skippedCount++;
                continue;
            }

            // Trigger-Filter (Down / Warning / Up / Reminder)
            if (!$this->channelMatchesEventType($channel, $device, $eventType)) {
                $skippedCount++;
                continue;
            }

            // Scope-Filter (all / locations / devices)
            if ($device instanceof Device) {
                $scope = NotificationScope::fromJson($channel->getScopeJson());
                if (!$scope->matchesDevice($device)) {
                    $skippedCount++;
                    continue;
                }
            }

            $inQuietHours = $this->quietHoursEvaluator->isInQuietHours($user, $utcNow);

            // Wiederholungs-Intervall für Reminder prüfen (inkl. Drosselung von SuppressedQuiet in Ruhezeiten)
            if ($isReminder && $device instanceof Device && !$this->isReminderDue($channel, $device, $utcNow, $inQuietHours)) {
                $skippedCount++;
                continue;
            }

            // Ruhezeiten (Quiet Hours) je Benutzer prüfen
            if ($inQuietHours) {
                $this->entityManager->persist(new NotificationLog(
                    channel: $channel,
                    device: $device,
                    eventType: $eventType,
                    status: NotificationDeliveryStatus::SuppressedQuiet,
                    errorMessage: 'Unterdrückt durch Ruhezeiten (Quiet Hours).',
                    sentAt: $utcNow,
                ));
                $suppressedQuietCount++;
                continue;
            }

            // Primär-Zustellung versuchen
            $deliveryError = $this->attemptChannelDelivery($channel, $message, $utcNow);
            if ($deliveryError === null) {
                $this->entityManager->persist(new NotificationLog(
                    channel: $channel,
                    device: $device,
                    eventType: $eventType,
                    status: NotificationDeliveryStatus::Sent,
                    errorMessage: null,
                    sentAt: $utcNow,
                ));
                $sentCount++;
                if ($channel->getType() === NotificationChannelType::Email) {
                    $emailAlreadySentForUser[$userId] = true;
                }
                continue;
            }

            // Fehler protokollieren (Graceful Degradation, ASVS V16.5.2)
            $this->entityManager->persist(new NotificationLog(
                channel: $channel,
                device: $device,
                eventType: $eventType,
                status: NotificationDeliveryStatus::Failed,
                errorMessage: $deliveryError,
                sentAt: $utcNow,
            ));
            $failedCount++;

            // Automatischer E-Mail-Fallback bei Ausfall eines Push-Kanals (sofern für diesen Nutzer noch keine Mail gesendet wurde)
            if ($channel->getType() !== NotificationChannelType::Email && !isset($emailAlreadySentForUser[$userId])) {
                $fallbackSuccess = $this->attemptEmailFallback(
                    user: $user,
                    failedChannel: $channel,
                    fallbackChannel: $fallbackEmailByUser[$userId] ?? null,
                    device: $device,
                    eventType: $eventType,
                    originalMessage: $message,
                    utcNow: $utcNow,
                );
                if ($fallbackSuccess) {
                    $fallbackSentCount++;
                    $emailAlreadySentForUser[$userId] = true;
                }
            }
        }

        if ($device instanceof Device && ($sentCount > 0 || $fallbackSentCount > 0)) {
            $device->setLastAlertAt($utcNow);
        }

        $this->entityManager->flush();

        return new NotificationDispatchSummary(
            sentCount: $sentCount,
            fallbackSentCount: $fallbackSentCount,
            suppressedQuietCount: $suppressedQuietCount,
            failedCount: $failedCount,
            skippedCount: $skippedCount,
        );
    }

    private function attemptChannelDelivery(
        NotificationChannel $channel,
        NotificationMessage $message,
        DateTimeImmutable $utcNow,
    ): ?string {
        try {
            $adapter = $this->channelRegistry->get($channel->getType());
            if (!$adapter instanceof NotificationChannelInterface) {
                $err = sprintf('Kein Adapter für Kanal-Typ "%s" registriert.', $channel->getType()->value);
                $channel->setLastError($err, $utcNow);

                return $err;
            }

            $config = $this->channelService->decryptConfig($channel);
            $adapter->send($config, $message);
            $channel->setLastError(null, $utcNow);

            return null;
        } catch (Throwable $exception) {
            $sanitized = $this->sanitizeErrorMessage($exception->getMessage());
            $channel->setLastError($sanitized, $utcNow);
            $this->logger->warning('Benachrichtigungskanal fehlgeschlagen.', [
                'channel_id' => $channel->getId(),
                'channel_type' => $channel->getType()->value,
                'exception' => $exception::class,
            ]);

            return $sanitized;
        }
    }

    private function attemptEmailFallback(
        User $user,
        NotificationChannel $failedChannel,
        ?NotificationChannel $fallbackChannel,
        ?Device $device,
        NotificationEventType $eventType,
        NotificationMessage $originalMessage,
        DateTimeImmutable $utcNow,
    ): bool {
        $emailAdapter = $this->channelRegistry->get(NotificationChannelType::Email);
        if (!$emailAdapter instanceof NotificationChannelInterface) {
            return false;
        }

        $fallbackMessage = new NotificationMessage(
            eventType: $originalMessage->eventType,
            title: '[E-Mail-Fallback] ' . $originalMessage->title,
            body: sprintf(
                "Automatischer E-Mail-Fallback, da der Kanal \"%s\" (%s) fehlgeschlagen ist.\n\n%s",
                $failedChannel->getLabel(),
                $failedChannel->getType()->value,
                $originalMessage->body,
            ),
            device: $originalMessage->device,
            deviceUrl: $originalMessage->deviceUrl,
            context: array_merge($originalMessage->context, [
                'fallback_for_channel' => $failedChannel->getLabel(),
                'fallback_from_channel_label' => $failedChannel->getLabel(),
                'fallback_from_channel_type' => $failedChannel->getType()->value,
            ]),
            occurredAt: $utcNow,
        );

        try {
            $emailConfig = $fallbackChannel instanceof NotificationChannel
                ? $this->channelService->decryptConfig($fallbackChannel)
                : ['to' => $user->getEmail()];

            $emailAdapter->send($emailConfig, $fallbackMessage);

            if ($fallbackChannel instanceof NotificationChannel) {
                $fallbackChannel->setLastError(null, $utcNow);
            }

            $this->entityManager->persist(new NotificationLog(
                channel: $fallbackChannel ?? $failedChannel,
                device: $device,
                eventType: $eventType,
                status: NotificationDeliveryStatus::FallbackSent,
                errorMessage: sprintf('Automatischer E-Mail-Fallback nach Fehler auf "%s".', $failedChannel->getLabel()),
                sentAt: $utcNow,
            ));

            return true;
        } catch (Throwable $exception) {
            $sanitized = $this->sanitizeErrorMessage($exception->getMessage());
            if ($fallbackChannel instanceof NotificationChannel) {
                $fallbackChannel->setLastError($sanitized, $utcNow);
            }
            $this->logger->error('Automatischer E-Mail-Fallback fehlgeschlagen.', [
                'failed_channel_id' => $failedChannel->getId(),
                'exception' => $exception::class,
            ]);

            return false;
        }
    }

    private function channelMatchesEventType(
        NotificationChannel $channel,
        ?Device $device,
        NotificationEventType $eventType,
    ): bool {
        return match ($eventType) {
            NotificationEventType::Down => $channel->shouldNotifyOnDown(),
            NotificationEventType::Warning => $channel->shouldNotifyOnWarning(),
            NotificationEventType::Up => $channel->shouldNotifyOnUp(),
            NotificationEventType::Reminder => $channel->getRepeatIntervalMinutes() > 0 && (
                ($device instanceof Device && $device->getStatus() === DeviceStatus::Warning)
                    ? $channel->shouldNotifyOnWarning()
                    : $channel->shouldNotifyOnDown()
            ),
            NotificationEventType::Digest => $channel->getType() === NotificationChannelType::Email,
            NotificationEventType::Test => true,
        };
    }

    private function isReminderDue(
        NotificationChannel $channel,
        Device $device,
        DateTimeImmutable $utcNow,
        bool $includeSuppressedQuiet = false,
    ): bool {
        $intervalMinutes = $channel->getRepeatIntervalMinutes();
        if ($intervalMinutes <= 0) {
            return false;
        }

        $statuses = [
            NotificationDeliveryStatus::Sent,
            NotificationDeliveryStatus::FallbackSent,
            NotificationDeliveryStatus::Failed,
        ];
        if ($includeSuppressedQuiet) {
            $statuses[] = NotificationDeliveryStatus::SuppressedQuiet;
        }

        $qb = $this->entityManager->createQueryBuilder()
            ->select('l.sentAt')
            ->from(NotificationLog::class, 'l')
            ->where('l.channel = :channel')
            ->andWhere('l.device = :device')
            ->andWhere('l.eventType IN (:events)')
            ->andWhere('l.status IN (:statuses)')
            ->setParameter('channel', $channel)
            ->setParameter('device', $device)
            ->setParameter('events', [
                NotificationEventType::Down,
                NotificationEventType::Warning,
                NotificationEventType::Reminder,
            ])
            ->setParameter('statuses', $statuses)
            ->orderBy('l.sentAt', 'DESC')
            ->addOrderBy('l.id', 'DESC')
            ->setMaxResults(1);

        $since = $device->getLastStatusChangeAt();
        if ($since !== null) {
            $qb->andWhere('l.sentAt >= :since')
                ->setParameter('since', $since->setTimezone(new DateTimeZone('UTC')));
        }

        /** @var mixed $lastSentRaw */
        $lastSentRaw = $qb->getQuery()->getOneOrNullResult();
        if (!is_array($lastSentRaw) || !isset($lastSentRaw['sentAt']) || !$lastSentRaw['sentAt'] instanceof DateTimeImmutable) {
            return true;
        }

        $lastSentUtc = $lastSentRaw['sentAt']->setTimezone(new DateTimeZone('UTC'));
        $elapsedSeconds = $utcNow->getTimestamp() - $lastSentUtc->getTimestamp();

        return $elapsedSeconds >= ($intervalMinutes * 60);
    }

    /**
     * @param list<string> $metricSummaries
     */
    private function buildDeviceMessage(
        Device $device,
        NotificationEventType $eventType,
        string $reason,
        array $metricSummaries,
        DateTimeImmutable $utcNow,
    ): NotificationMessage {
        $locationName = $device->getLocation()->getName();
        $deviceName = $device->getName();
        $tag = strtoupper($eventType->value);

        $title = sprintf('[%s] %s / %s', $tag, $locationName, $deviceName);

        $lines = [
            sprintf('Standort: %s', $locationName),
            sprintf('Gerät: %s', $deviceName),
        ];
        if ($device->getPlacement() !== null) {
            $lines[] = sprintf('Aufstellort: %s', $device->getPlacement());
        }
        $lines[] = sprintf('Status: %s', strtoupper($device->getStatus()->value));
        if ($reason !== '') {
            $lines[] = sprintf('Grund: %s', $reason);
        }
        if ($metricSummaries !== []) {
            $lines[] = 'Ausgelöste Metrik-Regeln: ' . implode('; ', $metricSummaries);
        }
        $lines[] = sprintf('Zeitpunkt: %s', $this->formatTimestampForText($utcNow));

        return new NotificationMessage(
            eventType: $eventType,
            title: $title,
            body: implode("\n", $lines),
            device: $device,
            deviceUrl: null,
            context: [
                'location_name' => $locationName,
                'device_id' => $device->getId(),
                'device_name' => $deviceName,
                'placement' => $device->getPlacement(),
                'status' => $device->getStatus()->value,
                'reason' => $reason !== '' ? $reason : null,
                'metric_summaries' => $metricSummaries !== [] ? implode('; ', $metricSummaries) : null,
            ],
            occurredAt: $utcNow,
        );
    }

    private function formatTimestampForText(DateTimeImmutable $utcNow): string
    {
        if ($this->timestampFormatter instanceof SystemTimestampFormatter) {
            return $this->timestampFormatter->format($utcNow)->toPlainText();
        }

        return $utcNow->format('d.m.Y H:i:s') . ' UTC';
    }

    /**
     * @return list<NotificationChannel>
     */
    private function findAllEnabledChannels(bool $onlyAdmins = false): array
    {
        $qb = $this->entityManager->createQueryBuilder()
            ->select('c', 'u')
            ->from(NotificationChannel::class, 'c')
            ->join('c.user', 'u')
            ->where('c.isEnabled = :enabled')
            ->andWhere('u.isActive = :active')
            ->setParameter('enabled', true)
            ->setParameter('active', true)
            ->orderBy('c.id', 'ASC');

        if ($onlyAdmins) {
            $qb->andWhere('u.role = :adminRole')
                ->setParameter('adminRole', UserRole::Admin);
        }

        /** @var list<NotificationChannel> $channels */
        $channels = $qb->getQuery()->getResult();

        return $channels;
    }

    private function sanitizeErrorMessage(string $raw): string
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $raw);
        $trimmed = is_string($cleaned) ? trim($cleaned) : '';
        if ($trimmed === '') {
            return 'Zustellung fehlgeschlagen.';
        }

        return mb_substr($trimmed, 0, self::MAX_ERROR_MESSAGE_LENGTH, 'UTF-8');
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
