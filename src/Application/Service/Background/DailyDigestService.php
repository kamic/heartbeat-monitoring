<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\SettingsService;
use App\Application\Service\System\SystemTimestampFormatter;
use App\Domain\Entity\Device;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\DailyDigestMailData;
use App\Infrastructure\Mail\SystemMailRenderer;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Idempotenter täglicher Status-Kurzbericht per E-Mail (ADR-10, ADR-14, T5.4).
 *
 * Umgesetzte Sicherheits- & Zuverlässigkeitsgarantien (OWASP ASVS 5.0.0 V2.3.4, V8.2.2, V13.4.5, V16.5.2):
 * - Idempotenz je Kalendertag in der konfigurierten Digest-Zeitzone über `digest.last_sent_date` (genau 1×/Tag)
 * - Strikte Objekt-Autorisierung je Empfänger: Viewer sehen ausschließlich zugewiesene Standorte/Geräte
 * - Admin-exklusiver optionaler Abschnitt für offene PHP-/Composer-Komponenten-Updates (für Viewer unsichtbar)
 * - Graceful Degradation: Ein Zustellfehler bei einem Empfänger blockiert nicht die übrigen Empfänger
 */
final readonly class DailyDigestService
{
    private const string DEFAULT_SEND_TIME = '08:00';
    private const string DEFAULT_TIMEZONE = 'Europe/Vienna';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private EmailNotificationAdapter $emailAdapter,
        private AuthorizationService $authorizationService,
        private DeviceService $deviceService,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        private ?DigestUpdateSectionProviderInterface $updateSectionProvider = null,
        private ?SystemMailRenderer $mailRenderer = null,
        private ?SystemTimestampFormatter $timestampFormatter = null,
    ) {
    }

    /**
     * Versendet den täglichen Statusbericht, sofern aktiviert, die Sendezeit erreicht ist und heute noch nicht gesendet wurde.
     */
    public function sendIfDue(?DateTimeImmutable $now = null, bool $force = false): DailyDigestResult
    {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        if (!$force && !$this->settingsService->getBool(SettingsService::KEY_DIGEST_ENABLED, false)) {
            return new DailyDigestResult(executed: false, skippedReason: 'disabled');
        }

        $digestTz = $this->resolveDigestTimezone();
        $localNow = $utcNow->setTimezone($digestTz);
        $todayDate = $localNow->format('Y-m-d');

        if (!$force) {
            $sendTime = $this->resolveSendTime();
            if ($localNow->format('H:i') < $sendTime) {
                return new DailyDigestResult(
                    executed: false,
                    digestDate: $todayDate,
                    skippedReason: 'not_due_yet',
                );
            }

            $lastSentDate = trim($this->settingsService->get(SettingsService::KEY_DIGEST_LAST_SENT_DATE) ?? '');
            if ($lastSentDate === $todayDate) {
                return new DailyDigestResult(
                    executed: false,
                    digestDate: $todayDate,
                    skippedReason: 'already_sent_today',
                );
            }
        }

        /** @var list<User> $recipients */
        $recipients = $this->entityManager->createQueryBuilder()
            ->select('u')
            ->from(User::class, 'u')
            ->where('u.isActive = :active')
            ->andWhere('u.dailyDigestEnabled = :digestEnabled')
            ->setParameter('active', true)
            ->setParameter('digestEnabled', true)
            ->orderBy('u.id', 'ASC')
            ->getQuery()
            ->getResult();

        if ($recipients === []) {
            if (!$force) {
                $this->settingsService->set(SettingsService::KEY_DIGEST_LAST_SENT_DATE, $todayDate);
            }

            return new DailyDigestResult(
                executed: true,
                recipientsTotal: 0,
                sentCount: 0,
                failedCount: 0,
                digestDate: $todayDate,
            );
        }

        /** @var list<Device> $allDevices */
        $allDevices = $this->entityManager->createQueryBuilder()
            ->select('d', 'l')
            ->from(Device::class, 'd')
            ->join('d.location', 'l')
            ->orderBy('l.name', 'ASC')
            ->addOrderBy('d.name', 'ASC')
            ->getQuery()
            ->getResult();

        $adminUpdateSection = null;
        if ($this->updateSectionProvider !== null) {
            try {
                $adminUpdateSection = $this->updateSectionProvider->buildAdminUpdateSection($utcNow);
            } catch (Throwable $exception) {
                $this->logger->warning('digest.update_section_failed', [
                    'error_class' => $exception::class,
                ]);
            }
        }

        $appName = trim($this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring');
        if ($appName === '') {
            $appName = 'Heartbeat Monitoring';
        }
        $subject = sprintf('[%s] Tagesbericht %s', $appName, $localNow->format('d.m.Y'));

        $sentCount = 0;
        $failedCount = 0;
        $adminDelivered = false;

        foreach ($recipients as $user) {
            $visibleDevices = array_values(array_filter(
                $allDevices,
                fn (Device $device): bool => $this->authorizationService->canViewDevice($user, $device),
            ));

            // Admin-exklusiver Update-Abschnitt (ASVS V13.4.5)
            $updateSectionForUser = $user->getRole() === UserRole::Admin ? $adminUpdateSection : null;

            $mailData = $this->buildReportData(
                appName: $appName,
                digestTz: $digestTz,
                utcNow: $utcNow,
                devices: $visibleDevices,
                adminUpdateSection: $updateSectionForUser,
            );
            $mailRenderer = $this->mailRenderer ?? SystemMailRenderer::createDefault();
            $rendered = $mailRenderer->renderDailyDigest($mailData);

            try {
                $this->emailAdapter->sendHtmlEmail($user->getEmail(), $subject, $rendered);
                $sentCount++;
                if ($user->getRole() === UserRole::Admin) {
                    $adminDelivered = true;
                }
            } catch (Throwable $exception) {
                $failedCount++;
                $this->logger->error('digest.delivery_failed', [
                    'user_id' => $user->getId(),
                    'error_class' => $exception::class,
                ]);
            }
        }

        if ($sentCount > 0) {
            if (!$force) {
                $this->settingsService->set(SettingsService::KEY_DIGEST_LAST_SENT_DATE, $todayDate);
            }

            if ($adminDelivered && $adminUpdateSection !== null) {
                try {
                    $this->updateSectionProvider->markDigestUpdatesNotified($utcNow);
                } catch (Throwable $exception) {
                    $this->logger->warning('digest.mark_updates_notified_failed', [
                        'error_class' => $exception::class,
                    ]);
                }
            }
        }

        $this->auditLogger->log(
            eventType: 'digest.sent',
            severity: $failedCount > 0 ? AuditSeverity::Warning : AuditSeverity::Info,
            actorUserId: null,
            ipAddress: null,
            targetType: 'system',
            targetId: 'daily_digest',
            details: [
                'digest_date' => $todayDate,
                'recipients_total' => count($recipients),
                'sent_count' => $sentCount,
                'failed_count' => $failedCount,
            ],
            occurredAt: $utcNow,
        );

        return new DailyDigestResult(
            executed: true,
            recipientsTotal: count($recipients),
            sentCount: $sentCount,
            failedCount: $failedCount,
            digestDate: $todayDate,
        );
    }

    /**
     * @param list<Device> $devices
     */
    private function buildReportData(
        string $appName,
        DateTimeZone $digestTz,
        DateTimeImmutable $utcNow,
        array $devices,
        ?string $adminUpdateSection,
    ): DailyDigestMailData {
        $counts = [
            'up' => 0,
            'warning' => 0,
            'down' => 0,
            'paused' => 0,
            'new' => 0,
        ];

        /** @var list<Device> $problemDevices */
        $problemDevices = [];
        /** @var array<string, array{up: int, warning: int, down: int, paused: int, new: int}> $byLocation */
        $byLocation = [];

        foreach ($devices as $device) {
            $locName = $device->getLocation()->getName();
            if (!isset($byLocation[$locName])) {
                $byLocation[$locName] = ['up' => 0, 'warning' => 0, 'down' => 0, 'paused' => 0, 'new' => 0];
            }

            if ($this->deviceService->isEffectivelyPaused($device, $utcNow) || $device->getStatus() === DeviceStatus::Paused) {
                $counts['paused']++;
                $byLocation[$locName]['paused']++;
                continue;
            }

            switch ($device->getStatus()) {
                case DeviceStatus::Up:
                case DeviceStatus::Started:
                    $counts['up']++;
                    $byLocation[$locName]['up']++;
                    break;
                case DeviceStatus::Warning:
                    $counts['warning']++;
                    $byLocation[$locName]['warning']++;
                    $problemDevices[] = $device;
                    break;
                case DeviceStatus::Down:
                    $counts['down']++;
                    $byLocation[$locName]['down']++;
                    $problemDevices[] = $device;
                    break;
                case DeviceStatus::New:
                    $counts['new']++;
                    $byLocation[$locName]['new']++;
                    break;
            }
        }

        $timestampFormatter = $this->timestampFormatter ?? new SystemTimestampFormatter($this->settingsService);
        $formattedTimestamp = $timestampFormatter->format($utcNow, $digestTz, 'd.m.Y H:i');

        $problemRows = [];
        foreach ($problemDevices as $device) {
            $lastPingAt = $device->getLastPingAt();
            if ($lastPingAt !== null) {
                $lastPingFormatted = $timestampFormatter->format($lastPingAt, $digestTz, 'd.m.Y H:i');
                $lastPingLocal = $lastPingFormatted->localFormatted;
                $lastPingUtc = $lastPingFormatted->isUtc ? null : $lastPingFormatted->utcShort;
            } else {
                $lastPingLocal = 'noch nie';
                $lastPingUtc = null;
            }

            $statusVal = $device->getStatus()->value;
            $problemRows[] = [
                'status' => $statusVal,
                'status_label' => strtoupper($statusVal),
                'location_name' => $device->getLocation()->getName(),
                'device_name' => $device->getName(),
                'placement' => $device->getPlacement(),
                'last_ping_local' => $lastPingLocal,
                'last_ping_utc' => $lastPingUtc,
            ];
        }

        $locationRows = [];
        foreach ($byLocation as $locName => $locCounts) {
            $locationRows[] = [
                'name' => $locName,
                'up' => $locCounts['up'],
                'warning' => $locCounts['warning'],
                'down' => $locCounts['down'],
                'paused' => $locCounts['paused'],
                'new' => $locCounts['new'],
            ];
        }

        return new DailyDigestMailData(
            appName: $appName,
            timestamp: $formattedTimestamp,
            totalDevices: count($devices),
            counts: $counts,
            problemDevices: $problemRows,
            locations: $locationRows,
            adminUpdateSection: $adminUpdateSection,
        );
    }

    private function resolveSendTime(): string
    {
        $raw = trim($this->settingsService->get(SettingsService::KEY_DIGEST_SEND_TIME, self::DEFAULT_SEND_TIME) ?? self::DEFAULT_SEND_TIME);
        if (preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/', $raw) !== 1) {
            return self::DEFAULT_SEND_TIME;
        }

        return $raw;
    }

    private function resolveDigestTimezone(): DateTimeZone
    {
        $fallbackTz = $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, self::DEFAULT_TIMEZONE) ?? self::DEFAULT_TIMEZONE;
        $raw = trim($this->settingsService->get(SettingsService::KEY_DIGEST_TIMEZONE, $fallbackTz) ?? self::DEFAULT_TIMEZONE);

        try {
            return new DateTimeZone($raw !== '' ? $raw : self::DEFAULT_TIMEZONE);
        } catch (Throwable) {
            return new DateTimeZone('UTC');
        }
    }
}
