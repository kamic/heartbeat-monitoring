<?php

declare(strict_types=1);

namespace App\Application\Service\System;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Background\DigestUpdateSectionProviderInterface;
use App\Application\Service\Cron\CronUpdateCheckRunnerInterface;
use App\Application\Service\Cron\CronUpdateCheckSummary;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * In-App-Service für Komponenten-Update- & CVE-Erinnerungen (ADR-14, T5.6).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V8.2.1 / V13.4.5: Streng `Admin`-exklusiv (keine Versions-/CVE-Informationen für `Viewer`)
 * - V13.2.4: Harte Host-Allowlist (`packagist.org`, `repo.packagist.org`, `www.php.net`) über `SafeHttpClient`
 *   ohne Übermittlung interner Host-, Domain-, Instanz- oder Benutzerdaten
 * - V15.2.1 / V15.2.3: Überwachung aller installierten Pakete (direkt + transitiv) auf CVEs sowie direkter
 *   Composer-Pakete & PHP-Laufzeit auf neue Releases
 * - V16.5.2: Graceful Degradation bei API-Ausfällen oder Timeout-Budget-Überschreitung (bestehende Daten bleiben erhalten)
 */
final readonly class ComponentUpdateCheckService implements
    DigestUpdateSectionProviderInterface,
    CronUpdateCheckRunnerInterface
{
    /**
     * Harte Host-Allowlist für ausgehende Update-/Advisory-Abfragen (ADR-14, ASVS V13.2.4).
     *
     * @var list<string>
     */
    public const array ALLOWED_HOSTS = [
        'packagist.org',
        'repo.packagist.org',
        'www.php.net',
    ];

    public const int DEFAULT_CVE_REMINDER_DAYS = 7;
    public const int MIN_CVE_REMINDER_DAYS = 1;
    public const int MAX_CVE_REMINDER_DAYS = 30;
    public const int MANUAL_CHECK_MAX_ATTEMPTS = 3;
    public const int MANUAL_CHECK_WINDOW_SECONDS = 300;
    public const int MANUAL_CHECK_TIMEOUT_SECONDS = 10;

    private const int ADVISORY_CHUNK_SIZE = 40;
    private const float MIN_REMAINING_BUDGET_SECONDS = 0.20;
    private const string NEUTRAL_USER_AGENT = 'HeartbeatMonitoring-UpdateCheck/1.0';
    private const string PACKAGE_NAME_PATTERN = '/^[a-z0-9](?:[_.-]?[a-z0-9]+)*\/[a-z0-9](?:[_.-]?[a-z0-9]+)*$/';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private SafeHttpClientInterface $httpClient,
        private InstalledComponentsProviderInterface $componentsProvider,
        private NotificationDispatcher $notificationDispatcher,
        private AuthorizationService $authorizationService,
        private RateLimiterService $rateLimiter,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * Cron-Stufe (1× pro UTC-Tag innerhalb des Zeitbudgets, ADR-11 / ADR-14).
     */
    public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary
    {
        $utcNow = $this->toUtc($now);

        if (!$this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_ENABLED, true)) {
            return new CronUpdateCheckSummary(executed: false, skippedReason: 'disabled');
        }

        if ($this->wasCheckedToday($utcNow)) {
            return new CronUpdateCheckSummary(executed: false, skippedReason: 'already_checked_today');
        }

        $safeTimeout = max(1, min(self::MANUAL_CHECK_TIMEOUT_SECONDS, $timeoutSeconds));
        $report = $this->executeCheck($utcNow, $safeTimeout);

        return new CronUpdateCheckSummary(
            executed: $report->executed,
            updatesFound: $report->updatesFound,
            cvesFound: $report->cvesFound,
            skippedReason: $report->skippedReason,
            failed: $report->hasTotalFailure(),
        );
    }

    /**
     * Manueller „Jetzt prüfen“-Durchlauf durch einen Administrator (rate-limitiert, ASVS V2.4.1 / V8.2.1).
     */
    public function checkNowForAdmin(
        User $actor,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): UpdateCheckReport {
        $this->authorizationService->assertAdmin($actor, 'system_updates.check', $ipAddress);

        $utcNow = $this->toUtc($now);
        $actorId = $actor->getId() ?? 0;
        $limit = $this->rateLimiter->consume(
            bucketKey: sprintf('admin_update_check:%d', $actorId),
            maxAttempts: self::MANUAL_CHECK_MAX_ATTEMPTS,
            windowSeconds: self::MANUAL_CHECK_WINDOW_SECONDS,
            now: $utcNow,
        );

        if (!$limit->allowed) {
            $this->auditLogger->log(
                eventType: 'system_updates.check_rate_limited',
                severity: AuditSeverity::Warning,
                actorUserId: $actor->getId(),
                ipAddress: $ipAddress,
                targetType: 'system_updates',
                details: ['retry_after_seconds' => $limit->retryAfterSeconds],
                occurredAt: $utcNow,
            );

            throw new UpdateCheckRateLimitedException($limit->retryAfterSeconds);
        }

        $report = $this->executeCheck($utcNow, self::MANUAL_CHECK_TIMEOUT_SECONDS);

        $this->auditLogger->log(
            eventType: 'system_updates.checked',
            severity: $report->hasTotalFailure() ? AuditSeverity::Warning : AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'system_updates',
            details: [
                'checked_sources' => $report->checkedSources,
                'failed_sources' => $report->failedSources,
                'updates_found' => $report->updatesFound,
                'cves_found' => $report->cvesFound,
                'cve_alerts_sent' => $report->cveAlertsSent,
                'resolved_count' => $report->resolvedCount,
            ],
            occurredAt: $utcNow,
        );

        return $report;
    }

    /**
     * Liefert die vollständige Admin-Ansicht („System & Updates“) inkl. Konfiguration & Banner-Zusammenfassung.
     *
     * @return array{
     *     settings: array{enabled: bool, notify_minor: bool, notify_major: bool, cve_reminder_days: int, last_checked_at: string|null},
     *     summary: array{total_open: int, security_open: int, regular_open: int, acknowledged_count: int},
     *     updates: list<array<string, mixed>>
     * }
     */
    public function listUpdatesForAdmin(
        User $actor,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): array {
        $this->authorizationService->assertAdmin($actor, 'system_updates.view', $ipAddress);

        $utcNow = $this->toUtc($now);
        $entities = $this->loadAllSorted();

        $updates = [];
        $securityOpen = 0;
        $regularOpen = 0;
        $acknowledgedCount = 0;

        foreach ($entities as $entity) {
            $suppressed = $entity->isSuppressed($utcNow);
            if ($suppressed) {
                $acknowledgedCount++;
            } elseif ($entity->getUpdateType() === ComponentUpdateType::Security) {
                $securityOpen++;
            } else {
                $regularOpen++;
            }

            $updates[] = $this->serializeUpdate($entity, $utcNow);
        }

        return [
            'settings' => $this->readSettings(),
            'summary' => [
                'total_open' => $securityOpen + $regularOpen,
                'security_open' => $securityOpen,
                'regular_open' => $regularOpen,
                'acknowledged_count' => $acknowledgedCount,
            ],
            'updates' => $updates,
        ];
    }

    /**
     * Kompakte Kennzahlen für das Admin-exklusive Dashboard-Hinweisbanner (T6.2, ASVS V13.4.5).
     *
     * @return array{total_open: int, security_open: int, regular_open: int, acknowledged_count: int}
     */
    public function getAdminBannerSummary(
        User $actor,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): array {
        $this->authorizationService->assertAdmin($actor, 'system_updates.banner', $ipAddress);

        $utcNow = $this->toUtc($now);
        $entities = $this->loadAllSorted();

        $securityOpen = 0;
        $regularOpen = 0;
        $acknowledgedCount = 0;

        foreach ($entities as $entity) {
            if ($entity->isSuppressed($utcNow)) {
                $acknowledgedCount++;
                continue;
            }

            if ($entity->getUpdateType() === ComponentUpdateType::Security) {
                $securityOpen++;
            } else {
                $regularOpen++;
            }
        }

        return [
            'total_open' => $securityOpen + $regularOpen,
            'security_open' => $securityOpen,
            'regular_open' => $regularOpen,
            'acknowledged_count' => $acknowledgedCount,
        ];
    }

    /**
     * Quittiert eine Update-Version (`acknowledge`), schaltet sie zeitlich stumm (`snooze`) oder hebt dies auf (`reset`).
     */
    public function acknowledgeForAdmin(
        User $actor,
        int $updateId,
        string $action,
        ?int $snoozeDays,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): ComponentUpdate {
        $this->authorizationService->assertAdmin($actor, 'system_updates.acknowledge', $ipAddress);

        $utcNow = $this->toUtc($now);
        $entity = $this->entityManager->find(ComponentUpdate::class, $updateId);
        if (!$entity instanceof ComponentUpdate) {
            throw new ComponentUpdateValidationException(['id' => 'Update-Eintrag wurde nicht gefunden.']);
        }

        $normalizedAction = strtolower(trim($action));
        if (!in_array($normalizedAction, ['acknowledge', 'snooze', 'reset'], true)) {
            throw new ComponentUpdateValidationException([
                'action' => 'Ungültige Aktion. Erlaubt sind acknowledge, snooze oder reset.',
            ]);
        }

        $details = [
            'component_type' => $entity->getComponentType()->value,
            'component_name' => $entity->getComponentName(),
            'update_type' => $entity->getUpdateType()->value,
            'latest_version' => $entity->getLatestVersion(),
            'action' => $normalizedAction,
        ];

        if ($normalizedAction === 'acknowledge') {
            $entity->acknowledgeCurrentVersion();
            $auditEvent = 'system_updates.acknowledged';
        } elseif ($normalizedAction === 'snooze') {
            $days = $snoozeDays ?? self::DEFAULT_CVE_REMINDER_DAYS;
            if ($days < 1 || $days > 90) {
                throw new ComponentUpdateValidationException([
                    'snooze_days' => 'Snooze-Dauer muss zwischen 1 und 90 Tagen liegen.',
                ]);
            }
            $until = $utcNow->modify('+' . $days . ' days');
            $entity->snoozeUntil($until);
            $details['snooze_days'] = $days;
            $details['snoozed_until'] = $until->format(DATE_ATOM);
            $auditEvent = 'system_updates.snoozed';
        } else {
            $entity->clearSuppression();
            $auditEvent = 'system_updates.unacknowledged';
        }

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: $auditEvent,
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'component_update',
            targetId: $entity->getId() !== null ? (string) $entity->getId() : null,
            details: $details,
            occurredAt: $utcNow,
        );

        return $entity;
    }

    /**
     * Speichert die Admin-Filter-Einstellungen für Komponenten- & CVE-Prüfungen (ADR-14).
     *
     * @return array{enabled: bool, notify_minor: bool, notify_major: bool, cve_reminder_days: int, last_checked_at: string|null}
     */
    public function updateSettingsForAdmin(
        User $actor,
        bool $enabled,
        bool $notifyMinor,
        bool $notifyMajor,
        int $cveReminderDays,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): array {
        $this->authorizationService->assertAdmin($actor, 'system_updates.configure', $ipAddress);

        if ($cveReminderDays < self::MIN_CVE_REMINDER_DAYS || $cveReminderDays > self::MAX_CVE_REMINDER_DAYS) {
            throw new ComponentUpdateValidationException([
                'cve_reminder_days' => sprintf(
                    'Das CVE-Erinnerungsintervall muss zwischen %d und %d Tagen liegen.',
                    self::MIN_CVE_REMINDER_DAYS,
                    self::MAX_CVE_REMINDER_DAYS,
                ),
            ]);
        }

        $utcNow = $this->toUtc($now);

        $this->settingsService->setMany([
            SettingsService::KEY_UPDATE_CHECK_ENABLED => $enabled ? '1' : '0',
            SettingsService::KEY_UPDATE_CHECK_NOTIFY_MINOR => $notifyMinor ? '1' : '0',
            SettingsService::KEY_UPDATE_CHECK_NOTIFY_MAJOR => $notifyMajor ? '1' : '0',
            SettingsService::KEY_UPDATE_CHECK_CVE_REMINDER_DAYS => (string) $cveReminderDays,
        ]);

        $this->auditLogger->log(
            eventType: 'system_updates.settings_updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'system_updates',
            details: [
                'enabled' => $enabled,
                'notify_minor' => $notifyMinor,
                'notify_major' => $notifyMajor,
                'cve_reminder_days' => $cveReminderDays,
            ],
            occurredAt: $utcNow,
        );

        return $this->readSettings();
    }

    /**
     * Erstellt den Admin-exklusiven Update-Abschnitt für `DailyDigestService` (ADR-14, ASVS V13.4.5).
     *
     * Reguläre Minor-/Patch-/Major-Updates erscheinen exakt 1× je neuer Version (gesteuert über `last_notified_at`
     * sowie `notify_minor` / `notify_major`). Offene, nicht unterdrückte Sicherheits-Advisories werden stets erwähnt.
     */
    public function buildAdminUpdateSection(DateTimeImmutable $utcNow): ?string
    {
        if (!$this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_ENABLED, true)) {
            return null;
        }

        $utc = $utcNow->setTimezone(new DateTimeZone('UTC'));
        $notifyMinor = $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MINOR, true);
        $notifyMajor = $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MAJOR, true);

        $entities = $this->loadAllSorted();
        $securityLines = [];
        $regularLines = [];

        foreach ($entities as $entity) {
            if ($entity->isSuppressed($utc)) {
                continue;
            }

            $type = $entity->getUpdateType();
            if ($type === ComponentUpdateType::Security) {
                $advisory = $entity->getAdvisoryId() !== null ? ' [' . $entity->getAdvisoryId() . ']' : '';
                $title = $entity->getAdvisoryTitle() !== null ? ' – ' . $entity->getAdvisoryTitle() : '';
                $securityLines[] = sprintf(
                    '  - [SICHERHEIT/%s] %s (%s -> %s)%s%s',
                    strtoupper($entity->getSeverity()->value),
                    $entity->getComponentName(),
                    $entity->getInstalledVersion(),
                    $entity->getLatestVersion(),
                    $advisory,
                    $title,
                );
                continue;
            }

            if (!$this->shouldIncludeRegularInDigest($entity, $notifyMinor, $notifyMajor)) {
                continue;
            }

            $regularLines[] = sprintf(
                '  - [%s] %s (%s): %s -> %s',
                strtoupper($type->value),
                $entity->getComponentName(),
                $entity->getComponentType()->value,
                $entity->getInstalledVersion(),
                $entity->getLatestVersion(),
            );
        }

        if ($securityLines === [] && $regularLines === []) {
            return null;
        }

        $lines = ['System- & Komponenten-Updates (nur für Administratoren):'];
        if ($securityLines !== []) {
            $lines[] = 'Offene Sicherheits-Advisories (CVEs):';
            foreach ($securityLines as $line) {
                $lines[] = $line;
            }
        }
        if ($regularLines !== []) {
            $lines[] = 'Neue reguläre Versionen:';
            foreach ($regularLines as $line) {
                $lines[] = $line;
            }
        }
        $lines[] = 'Details, Quittieren oder Snooze finden Sie unter Einstellungen -> System & Updates.';

        return implode("\n", $lines);
    }

    /**
     * Markiert reguläre Updates nach erfolgreichem Admin-Tagesbericht als gemeldet (genau 1× je Version).
     */
    public function markDigestUpdatesNotified(DateTimeImmutable $utcNow): void
    {
        $utc = $utcNow->setTimezone(new DateTimeZone('UTC'));
        $notifyMinor = $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MINOR, true);
        $notifyMajor = $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MAJOR, true);

        $entities = $this->loadAllSorted();
        $dirty = false;

        foreach ($entities as $entity) {
            if ($entity->isSuppressed($utc)) {
                continue;
            }

            if (!$this->shouldIncludeRegularInDigest($entity, $notifyMinor, $notifyMajor)) {
                continue;
            }

            $entity->markNotified($utc);
            $dirty = true;
        }

        if ($dirty) {
            $this->entityManager->flush();
        }
    }

    /**
     * Serialisiert ein `ComponentUpdate`-Entity für Admin-API/UI-Antworten.
     *
     * @return array<string, mixed>
     */
    public function serializeUpdate(ComponentUpdate $entity, ?DateTimeImmutable $now = null): array
    {
        $utcNow = $this->toUtc($now);

        return [
            'id' => $entity->getId(),
            'component_type' => $entity->getComponentType()->value,
            'component_name' => $entity->getComponentName(),
            'installed_version' => $entity->getInstalledVersion(),
            'latest_version' => $entity->getLatestVersion(),
            'update_type' => $entity->getUpdateType()->value,
            'advisory_id' => $entity->getAdvisoryId(),
            'advisory_title' => $entity->getAdvisoryTitle(),
            'advisory_url' => $entity->getAdvisoryUrl(),
            'severity' => $entity->getSeverity()->value,
            'first_detected_at' => $entity->getFirstDetectedAt()->setTimezone(new DateTimeZone('UTC'))->format(DATE_ATOM),
            'last_checked_at' => $entity->getLastCheckedAt()->setTimezone(new DateTimeZone('UTC'))->format(DATE_ATOM),
            'last_notified_at' => $entity->getLastNotifiedAt()?->setTimezone(new DateTimeZone('UTC'))->format(DATE_ATOM),
            'acknowledged_version' => $entity->getAcknowledgedVersion(),
            'snoozed_until' => $entity->getSnoozedUntil()?->setTimezone(new DateTimeZone('UTC'))->format(DATE_ATOM),
            'is_suppressed' => $entity->isSuppressed($utcNow),
        ];
    }

    /**
     * Führt den eigentlichen Outbound-Abgleich, DB-Sync und die sofortige CVE-Alarmierung aus.
     */
    private function executeCheck(DateTimeImmutable $utcNow, int $timeoutSeconds): UpdateCheckReport
    {
        $snapshot = $this->componentsProvider->collect();
        $deadline = microtime(true) + (float) $timeoutSeconds;

        $checkedSources = 0;
        $failedSources = 0;

        /** @var array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}> $findings */
        $findings = [];

        // 1. Packagist Security Advisories für ALLE installierten Pakete (direkt + transitiv)
        $advisoriesChecked = false;
        if ($snapshot->composerPackages !== []) {
            [$advisoriesOk, $advisoryFindings] = $this->fetchComposerSecurityAdvisories($snapshot->composerPackages, $deadline);
            if ($advisoriesOk) {
                $advisoriesChecked = true;
                $checkedSources++;
                foreach ($advisoryFindings as $key => $finding) {
                    $findings[$key] = $finding;
                }
            } else {
                $failedSources++;
            }
        } else {
            $advisoriesChecked = true;
        }

        // 2. PHP-Laufzeitversion gegen www.php.net
        $phpChecked = false;
        if ($this->remainingSeconds($deadline) >= self::MIN_REMAINING_BUDGET_SECONDS) {
            [$phpOk, $phpFindings] = $this->fetchPhpUpdates($snapshot->phpVersion, $deadline);
            if ($phpOk) {
                $phpChecked = true;
                $checkedSources++;
                foreach ($phpFindings as $key => $finding) {
                    $findings[$key] = $finding;
                }
            } else {
                $failedSources++;
            }
        }

        // 3. Direkte Composer-Pakete gegen repo.packagist.org
        /** @var array<string, true> $checkedDirectPackages */
        $checkedDirectPackages = [];
        /** @var array<string, true> $allDirectPackageNames */
        $allDirectPackageNames = [];

        foreach ($snapshot->composerPackages as $pkg) {
            if ($pkg->isDirect) {
                $allDirectPackageNames[strtolower($pkg->name)] = true;
            }
        }

        foreach ($snapshot->composerPackages as $pkg) {
            if (!$pkg->isDirect) {
                continue;
            }

            if ($this->remainingSeconds($deadline) < self::MIN_REMAINING_BUDGET_SECONDS) {
                break;
            }

            [$pkgOk, $pkgFindings] = $this->fetchDirectPackageUpdates($pkg, $deadline);
            if ($pkgOk) {
                $checkedDirectPackages[strtolower($pkg->name)] = true;
                $checkedSources++;
                foreach ($pkgFindings as $key => $finding) {
                    $findings[$key] = $finding;
                }
            } else {
                $failedSources++;
            }
        }

        // Transaktionale Synchronisierung in component_updates (ASVS V2.3.3, V16.5.2)
        $resolvedCount = 0;
        if ($checkedSources > 0) {
            $resolvedCount = $this->syncFindings(
                findings: $findings,
                advisoriesChecked: $advisoriesChecked,
                phpChecked: $phpChecked,
                checkedDirectPackages: $checkedDirectPackages,
                allDirectPackageNames: $allDirectPackageNames,
                utcNow: $utcNow,
            );

            $this->settingsService->set(
                SettingsService::KEY_UPDATE_CHECK_LAST_CHECKED_AT,
                $utcNow->format(DATE_ATOM),
            );
        }

        // Sofortige Admin-Alarme für neue CVEs + 7-Tage-Wiederholung
        $cveAlertsSent = $this->dispatchDueCveAlerts($utcNow);

        // Aktuelle offene Bestände zählen
        $allEntities = $this->loadAllSorted();
        $updatesFound = 0;
        $cvesFound = 0;
        foreach ($allEntities as $entity) {
            if ($entity->isSuppressed($utcNow)) {
                continue;
            }

            if ($entity->getUpdateType() === ComponentUpdateType::Security) {
                $cvesFound++;
            } else {
                $updatesFound++;
            }
        }

        return new UpdateCheckReport(
            executed: true,
            checkedSources: $checkedSources,
            failedSources: $failedSources,
            updatesFound: $updatesFound,
            cvesFound: $cvesFound,
            cveAlertsSent: $cveAlertsSent,
            resolvedCount: $resolvedCount,
            checkedAt: $utcNow,
        );
    }

    /**
     * @param list<InstalledComponent> $packages
     *
     * @return array{0: bool, 1: array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}>}
     */
    private function fetchComposerSecurityAdvisories(array $packages, float $deadline): array
    {
        /** @var array<string, InstalledComponent> $byName */
        $byName = [];
        foreach ($packages as $pkg) {
            $normalized = strtolower($pkg->name);
            if (preg_match(self::PACKAGE_NAME_PATTERN, $normalized) === 1) {
                $byName[$normalized] = $pkg;
            }
        }

        if ($byName === []) {
            return [true, []];
        }

        $chunks = array_chunk(array_keys($byName), self::ADVISORY_CHUNK_SIZE);
        $findings = [];

        foreach ($chunks as $chunk) {
            $remaining = $this->remainingSeconds($deadline);
            if ($remaining < self::MIN_REMAINING_BUDGET_SECONDS) {
                return [false, []];
            }

            $queryParts = [];
            foreach ($chunk as $packageName) {
                $queryParts[] = 'packages[]=' . rawurlencode($packageName);
            }
            $url = 'https://packagist.org/api/security-advisories/?' . implode('&', $queryParts);

            $decoded = $this->fetchJson($url, $remaining);
            if ($decoded === null) {
                return [false, []];
            }

            $advisoriesMap = $decoded['advisories'] ?? null;
            if (!is_array($advisoriesMap)) {
                continue;
            }

            foreach ($advisoriesMap as $pkgNameRaw => $advisoryList) {
                if (!is_string($pkgNameRaw) || !is_array($advisoryList)) {
                    continue;
                }

                $pkgName = strtolower($pkgNameRaw);
                if (!isset($byName[$pkgName])) {
                    continue;
                }

                $installedPkg = $byName[$pkgName];

                foreach ($advisoryList as $advisory) {
                    if (!is_array($advisory)) {
                        continue;
                    }

                    $affectedVersions = isset($advisory['affectedVersions']) && is_string($advisory['affectedVersions'])
                        ? trim($advisory['affectedVersions'])
                        : '';
                    if ($affectedVersions === '' || !SemverHelper::matchesAffectedRange($installedPkg->version, $affectedVersions)) {
                        continue;
                    }

                    $cveRaw = isset($advisory['cve']) && is_string($advisory['cve']) ? trim($advisory['cve']) : '';
                    $pksaRaw = isset($advisory['advisoryId']) && is_string($advisory['advisoryId']) ? trim($advisory['advisoryId']) : '';
                    $advisoryId = $cveRaw !== '' ? $cveRaw : $pksaRaw;
                    if ($advisoryId === '') {
                        continue;
                    }
                    $advisoryId = mb_substr($this->sanitizeText($advisoryId), 0, 100, 'UTF-8');

                    $titleRaw = isset($advisory['title']) && is_string($advisory['title']) ? $advisory['title'] : 'Sicherheits-Advisory';
                    $advisoryTitle = mb_substr($this->sanitizeText($titleRaw), 0, 255, 'UTF-8');

                    $linkRaw = isset($advisory['link']) && is_string($advisory['link']) ? trim($advisory['link']) : '';
                    $advisoryUrl = $this->sanitizeHttpsUrl($linkRaw);

                    $severityRaw = isset($advisory['severity']) && is_string($advisory['severity']) ? $advisory['severity'] : 'high';
                    $severity = $this->mapAdvisorySeverity($severityRaw);

                    $latestHint = $this->extractFixVersionHint($affectedVersions);

                    $identity = ComponentUpdate::buildIdentityKey(
                        ComponentType::Composer,
                        $pkgName,
                        ComponentUpdateType::Security,
                        $advisoryId,
                    );

                    $findings[$identity] = [
                        'componentType' => ComponentType::Composer,
                        'componentName' => $pkgName,
                        'installedVersion' => $installedPkg->version,
                        'latestVersion' => $latestHint,
                        'updateType' => ComponentUpdateType::Security,
                        'severity' => $severity,
                        'advisoryId' => $advisoryId,
                        'advisoryTitle' => $advisoryTitle,
                        'advisoryUrl' => $advisoryUrl,
                    ];
                }
            }
        }

        return [true, $findings];
    }

    /**
     * @return array{0: bool, 1: array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}>}
     */
    private function fetchPhpUpdates(string $installedPhpRaw, float $deadline): array
    {
        $installedParsed = SemverHelper::parse($installedPhpRaw);
        if ($installedParsed === null) {
            return [false, []];
        }

        $remaining = $this->remainingSeconds($deadline);
        if ($remaining < self::MIN_REMAINING_BUDGET_SECONDS) {
            return [false, []];
        }

        $url = sprintf('https://www.php.net/releases/index.php?json&version=%d', $installedParsed['major']);
        $decoded = $this->fetchJson($url, $remaining);
        if ($decoded === null) {
            return [false, []];
        }

        $candidateVersions = $this->extractPhpReleaseVersions($decoded);
        if ($candidateVersions === []) {
            return [true, []];
        }

        $findings = $this->buildRegularVersionFindings(
            componentType: ComponentType::Php,
            componentName: 'php',
            installedVersion: $installedParsed['normalized'],
            candidateVersions: $candidateVersions,
        );

        return [true, $findings];
    }

    /**
     * @return array{0: bool, 1: array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}>}
     */
    private function fetchDirectPackageUpdates(InstalledComponent $pkg, float $deadline): array
    {
        $pkgName = strtolower($pkg->name);
        if (preg_match(self::PACKAGE_NAME_PATTERN, $pkgName) !== 1) {
            return [false, []];
        }

        $remaining = $this->remainingSeconds($deadline);
        if ($remaining < self::MIN_REMAINING_BUDGET_SECONDS) {
            return [false, []];
        }

        $url = sprintf('https://repo.packagist.org/p2/%s.json', $pkgName);
        $decoded = $this->fetchJson($url, $remaining);
        if ($decoded === null) {
            return [false, []];
        }

        $packagesNode = $decoded['packages'] ?? null;
        if (!is_array($packagesNode)) {
            return [true, []];
        }

        $releases = $packagesNode[$pkgName] ?? null;
        if (!is_array($releases)) {
            return [true, []];
        }

        $candidateVersions = [];
        foreach ($releases as $release) {
            if (!is_array($release)) {
                continue;
            }

            $ver = $release['version'] ?? null;
            if (is_string($ver) && SemverHelper::isStable($ver)) {
                $normalized = SemverHelper::normalize($ver);
                if ($normalized !== null) {
                    $candidateVersions[] = $normalized;
                }
            }
        }

        $findings = $this->buildRegularVersionFindings(
            componentType: ComponentType::Composer,
            componentName: $pkgName,
            installedVersion: $pkg->version,
            candidateVersions: $candidateVersions,
        );

        return [true, $findings];
    }

    /**
     * Ermittelt das höchste stabile Update im selben Major-Zweig (`minor`/`patch`) sowie ggf. das höchste `major`-Update.
     *
     * @param list<string> $candidateVersions
     *
     * @return array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}>
     */
    private function buildRegularVersionFindings(
        ComponentType $componentType,
        string $componentName,
        string $installedVersion,
        array $candidateVersions,
    ): array {
        $installedParsed = SemverHelper::parse($installedVersion);
        if ($installedParsed === null) {
            return [];
        }

        $bestSameMajor = null;
        $bestHigherMajor = null;

        foreach ($candidateVersions as $candidate) {
            $parsed = SemverHelper::parse($candidate);
            if ($parsed === null || $parsed['isPrerelease']) {
                continue;
            }

            if (SemverHelper::compare($parsed['normalized'], $installedParsed['normalized']) <= 0) {
                continue;
            }

            if ($parsed['major'] === $installedParsed['major']) {
                if ($bestSameMajor === null || SemverHelper::compare($parsed['normalized'], $bestSameMajor) > 0) {
                    $bestSameMajor = $parsed['normalized'];
                }
            } elseif ($parsed['major'] > $installedParsed['major']) {
                if ($bestHigherMajor === null || SemverHelper::compare($parsed['normalized'], $bestHigherMajor) > 0) {
                    $bestHigherMajor = $parsed['normalized'];
                }
            }
        }

        $findings = [];

        if ($bestSameMajor !== null) {
            $sameMajorType = SemverHelper::classifyUpdate($installedParsed['normalized'], $bestSameMajor);
            if ($sameMajorType !== null) {
                $identity = ComponentUpdate::buildIdentityKey($componentType, $componentName, $sameMajorType, null);
                $findings[$identity] = [
                    'componentType' => $componentType,
                    'componentName' => $componentName,
                    'installedVersion' => $installedParsed['normalized'],
                    'latestVersion' => $bestSameMajor,
                    'updateType' => $sameMajorType,
                    'severity' => ComponentUpdateSeverity::Info,
                    'advisoryId' => null,
                    'advisoryTitle' => null,
                    'advisoryUrl' => null,
                ];
            }
        }

        if ($bestHigherMajor !== null) {
            $identity = ComponentUpdate::buildIdentityKey($componentType, $componentName, ComponentUpdateType::Major, null);
            $findings[$identity] = [
                'componentType' => $componentType,
                'componentName' => $componentName,
                'installedVersion' => $installedParsed['normalized'],
                'latestVersion' => $bestHigherMajor,
                'updateType' => ComponentUpdateType::Major,
                'severity' => ComponentUpdateSeverity::Low,
                'advisoryId' => null,
                'advisoryTitle' => null,
                'advisoryUrl' => null,
            ];
        }

        return $findings;
    }

    /**
     * Synchronisiert erkannte Updates & CVEs transaktional in `component_updates` und entfernt behobene Einträge
     * ausschließlich für erfolgreich geprüfte Quellen (Graceful Degradation, ASVS V2.3.3 / V16.5.2).
     *
     * @param array<string, array{componentType: ComponentType, componentName: string, installedVersion: string, latestVersion: string, updateType: ComponentUpdateType, severity: ComponentUpdateSeverity, advisoryId: ?string, advisoryTitle: ?string, advisoryUrl: ?string}> $findings
     * @param array<string, true> $checkedDirectPackages
     * @param array<string, true> $allDirectPackageNames
     */
    private function syncFindings(
        array $findings,
        bool $advisoriesChecked,
        bool $phpChecked,
        array $checkedDirectPackages,
        array $allDirectPackageNames,
        DateTimeImmutable $utcNow,
    ): int {
        $resolvedCount = 0;

        $this->entityManager->wrapInTransaction(function () use (
            $findings,
            $advisoriesChecked,
            $phpChecked,
            $checkedDirectPackages,
            $allDirectPackageNames,
            $utcNow,
            &$resolvedCount,
        ): void {
            /** @var list<ComponentUpdate> $existingEntities */
            $existingEntities = $this->entityManager->getRepository(ComponentUpdate::class)->findAll();
            /** @var array<string, ComponentUpdate> $existingByKey */
            $existingByKey = [];
            foreach ($existingEntities as $entity) {
                $existingByKey[$entity->getIdentityKey()] = $entity;
            }

            // Upsert aller aktuellen Funde
            foreach ($findings as $identityKey => $finding) {
                if (isset($existingByKey[$identityKey])) {
                    $existingByKey[$identityKey]->refreshFromCheck(
                        installedVersion: $finding['installedVersion'],
                        latestVersion: $finding['latestVersion'],
                        severity: $finding['severity'],
                        advisoryTitle: $finding['advisoryTitle'],
                        advisoryUrl: $finding['advisoryUrl'],
                        checkedAt: $utcNow,
                    );
                    continue;
                }

                $newEntity = new ComponentUpdate(
                    componentType: $finding['componentType'],
                    componentName: $finding['componentName'],
                    installedVersion: $finding['installedVersion'],
                    latestVersion: $finding['latestVersion'],
                    updateType: $finding['updateType'],
                    severity: $finding['severity'],
                    advisoryId: $finding['advisoryId'],
                    advisoryTitle: $finding['advisoryTitle'],
                    advisoryUrl: $finding['advisoryUrl'],
                    now: $utcNow,
                );
                $this->entityManager->persist($newEntity);
            }

            // Behobene Einträge nur für erfolgreich abgefragte Quellen entfernen
            foreach ($existingByKey as $identityKey => $entity) {
                if (isset($findings[$identityKey])) {
                    continue;
                }

                $shouldPrune = false;
                if ($entity->getUpdateType() === ComponentUpdateType::Security) {
                    $shouldPrune = $advisoriesChecked;
                } elseif ($entity->getComponentType() === ComponentType::Php) {
                    $shouldPrune = $phpChecked;
                } elseif ($entity->getComponentType() === ComponentType::Composer) {
                    $pkgName = strtolower($entity->getComponentName());
                    $shouldPrune = isset($checkedDirectPackages[$pkgName]) || !isset($allDirectPackageNames[$pkgName]);
                }

                if ($shouldPrune) {
                    $this->entityManager->remove($entity);
                    $resolvedCount++;
                }
            }

            $this->entityManager->flush();
        });

        return $resolvedCount;
    }

    /**
     * Versendet sofortige Admin-Alarme für neue CVEs sowie periodische Wiederholungen (Standard: alle 7 Tage).
     */
    private function dispatchDueCveAlerts(DateTimeImmutable $utcNow): int
    {
        $reminderDays = $this->readCveReminderDays();
        $reminderIntervalSeconds = $reminderDays * 86400;

        /** @var list<ComponentUpdate> $securityUpdates */
        $securityUpdates = $this->entityManager->getRepository(ComponentUpdate::class)->findBy(
            ['updateType' => ComponentUpdateType::Security],
            ['id' => 'ASC'],
        );

        /** @var list<ComponentUpdate> $dueCves */
        $dueCves = [];
        foreach ($securityUpdates as $update) {
            if ($update->isSuppressed($utcNow)) {
                continue;
            }

            $lastNotified = $update->getLastNotifiedAt();
            if ($lastNotified === null) {
                $dueCves[] = $update;
                continue;
            }

            $elapsed = $utcNow->getTimestamp() - $lastNotified->setTimezone(new DateTimeZone('UTC'))->getTimestamp();
            if ($elapsed >= $reminderIntervalSeconds) {
                $dueCves[] = $update;
            }
        }

        if ($dueCves === []) {
            return 0;
        }

        usort($dueCves, static fn (ComponentUpdate $a, ComponentUpdate $b): int => $b->getSeverity()->priorityWeight() <=> $a->getSeverity()->priorityWeight());

        $count = count($dueCves);
        $title = $count === 1
            ? sprintf('[SICHERHEIT] 1 offene Sicherheitslücke (CVE) erkannt: %s', $dueCves[0]->getComponentName())
            : sprintf('[SICHERHEIT] %d offene Sicherheitslücken (CVEs) erkannt', $count);

        $lines = [
            'Es wurden sicherheitsrelevante Advisories für installierte Komponenten erkannt:',
            '',
        ];

        foreach ($dueCves as $cve) {
            $idLabel = $cve->getAdvisoryId() ?? 'Advisory';
            $lines[] = sprintf(
                '- [%s] %s (%s -> %s) | %s: %s',
                strtoupper($cve->getSeverity()->value),
                $cve->getComponentName(),
                $cve->getInstalledVersion(),
                $cve->getLatestVersion(),
                $idLabel,
                $cve->getAdvisoryTitle() ?? 'Sicherheitsupdate empfohlen',
            );
            if ($cve->getAdvisoryUrl() !== null) {
                $lines[] = '  Referenz: ' . $cve->getAdvisoryUrl();
            }
        }

        $lines[] = '';
        $lines[] = sprintf(
            'Hinweis: Diese Sicherheitsmeldung wiederholt sich alle %d Tage, bis das Paket aktualisiert oder im Admin-Bereich unter „System & Updates“ quittiert/stummgeschaltet wurde.',
            $reminderDays,
        );

        try {
            $summary = $this->notificationDispatcher->dispatchAdminAlert(
                eventType: NotificationEventType::Down,
                title: $title,
                body: implode("\n", $lines),
                context: [
                    'cve_count' => $count,
                    'reminder_days' => $reminderDays,
                ],
                now: $utcNow,
            );
        } catch (Throwable $exception) {
            $this->logger->error('system_updates.cve_alert_dispatch_failed', [
                'exception' => $exception::class,
                'cve_count' => $count,
            ]);

            return 0;
        }

        $deliveredCount = $summary->sentCount + $summary->fallbackSentCount;
        if ($deliveredCount > 0) {
            foreach ($dueCves as $cve) {
                $cve->markNotified($utcNow);
            }
            $this->entityManager->flush();

            $this->auditLogger->log(
                eventType: 'system_updates.cve_alert_sent',
                severity: AuditSeverity::Warning,
                details: [
                    'cve_count' => $count,
                    'channels_delivered' => $deliveredCount,
                ],
                occurredAt: $utcNow,
            );
        }

        return $deliveredCount;
    }

    /**
     * Führt eine SSRF-gehärtete JSON-GET-Anfrage innerhalb der harten Host-Allowlist aus (ASVS V13.2.4 / V16.5.2).
     *
     * @return array<string|int, mixed>|null
     */
    private function fetchJson(string $url, float $remainingSeconds): ?array
    {
        $requestTimeout = max(1, min(5, (int) ceil($remainingSeconds)));
        $connectTimeout = max(1, min(2, $requestTimeout));

        try {
            $response = $this->httpClient->request(
                method: 'GET',
                url: $url,
                headers: [
                    'Accept' => 'application/json',
                    'User-Agent' => self::NEUTRAL_USER_AGENT,
                ],
                body: null,
                allowedHosts: self::ALLOWED_HOSTS,
                connectTimeoutSeconds: $connectTimeout,
                timeoutSeconds: $requestTimeout,
            );
        } catch (Throwable $exception) {
            $parts = parse_url($url);
            $host = is_array($parts) && isset($parts['host']) ? $parts['host'] : 'unknown';
            $this->logger->warning('system_updates.outbound_request_failed', [
                'host' => $host,
                'exception' => $exception::class,
            ]);

            return null;
        }

        if ($response->statusCode !== 200) {
            $parts = parse_url($url);
            $host = is_array($parts) && isset($parts['host']) ? $parts['host'] : 'unknown';
            $this->logger->warning('system_updates.outbound_http_status', [
                'host' => $host,
                'status_code' => $response->statusCode,
            ]);

            return null;
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body, true);

        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Extrahiert alle stabilen PHP-Release-Versionen aus beiden bekannten `php.net/releases/index.php?json`-Formaten.
     *
     * @param array<string|int, mixed> $decoded
     *
     * @return list<string>
     */
    private function extractPhpReleaseVersions(array $decoded): array
    {
        $versions = [];

        if (isset($decoded['version']) && is_string($decoded['version'])) {
            $norm = SemverHelper::normalize($decoded['version']);
            if ($norm !== null && SemverHelper::isStable($norm)) {
                $versions[] = $norm;
            }
        }

        foreach ($decoded as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            if (isset($entry['version']) && is_string($entry['version'])) {
                $norm = SemverHelper::normalize($entry['version']);
                if ($norm !== null && SemverHelper::isStable($norm)) {
                    $versions[] = $norm;
                }
            }
        }

        return array_values(array_unique($versions));
    }

    /**
     * @return list<ComponentUpdate>
     */
    private function loadAllSorted(): array
    {
        /** @var list<ComponentUpdate> $entities */
        $entities = $this->entityManager->getRepository(ComponentUpdate::class)->findAll();

        usort($entities, static function (ComponentUpdate $a, ComponentUpdate $b): int {
            $aIsSec = $a->getUpdateType() === ComponentUpdateType::Security ? 1 : 0;
            $bIsSec = $b->getUpdateType() === ComponentUpdateType::Security ? 1 : 0;
            if ($aIsSec !== $bIsSec) {
                return $bIsSec <=> $aIsSec;
            }

            $sevCmp = $b->getSeverity()->priorityWeight() <=> $a->getSeverity()->priorityWeight();
            if ($sevCmp !== 0) {
                return $sevCmp;
            }

            $nameCmp = strcmp($a->getComponentName(), $b->getComponentName());
            if ($nameCmp !== 0) {
                return $nameCmp;
            }

            return strcmp($a->getUpdateType()->value, $b->getUpdateType()->value);
        });

        return $entities;
    }

    private function shouldIncludeRegularInDigest(
        ComponentUpdate $entity,
        bool $notifyMinor,
        bool $notifyMajor,
    ): bool {
        if ($entity->getLastNotifiedAt() !== null) {
            return false;
        }

        return match ($entity->getUpdateType()) {
            ComponentUpdateType::Minor, ComponentUpdateType::Patch => $notifyMinor,
            ComponentUpdateType::Major => $notifyMajor,
            ComponentUpdateType::Security => false,
        };
    }

    /**
     * @return array{enabled: bool, notify_minor: bool, notify_major: bool, cve_reminder_days: int, last_checked_at: string|null}
     */
    private function readSettings(): array
    {
        $lastCheckedRaw = $this->settingsService->get(SettingsService::KEY_UPDATE_CHECK_LAST_CHECKED_AT);
        $lastChecked = is_string($lastCheckedRaw) && trim($lastCheckedRaw) !== '' ? trim($lastCheckedRaw) : null;

        return [
            'enabled' => $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_ENABLED, true),
            'notify_minor' => $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MINOR, true),
            'notify_major' => $this->settingsService->getBool(SettingsService::KEY_UPDATE_CHECK_NOTIFY_MAJOR, true),
            'cve_reminder_days' => $this->readCveReminderDays(),
            'last_checked_at' => $lastChecked,
        ];
    }

    private function readCveReminderDays(): int
    {
        $configured = $this->settingsService->getInt(
            SettingsService::KEY_UPDATE_CHECK_CVE_REMINDER_DAYS,
            self::DEFAULT_CVE_REMINDER_DAYS,
        );

        return max(self::MIN_CVE_REMINDER_DAYS, min(self::MAX_CVE_REMINDER_DAYS, $configured));
    }

    private function wasCheckedToday(DateTimeImmutable $utcNow): bool
    {
        $raw = $this->settingsService->get(SettingsService::KEY_UPDATE_CHECK_LAST_CHECKED_AT);
        if (!is_string($raw) || trim($raw) === '') {
            return false;
        }

        try {
            $lastChecked = (new DateTimeImmutable(trim($raw)))->setTimezone(new DateTimeZone('UTC'));
        } catch (Throwable) {
            return false;
        }

        return $lastChecked->format('Y-m-d') === $utcNow->format('Y-m-d');
    }

    private function mapAdvisorySeverity(string $raw): ComponentUpdateSeverity
    {
        return match (strtolower(trim($raw))) {
            'critical' => ComponentUpdateSeverity::Critical,
            'high' => ComponentUpdateSeverity::High,
            'medium', 'moderate' => ComponentUpdateSeverity::Medium,
            'low' => ComponentUpdateSeverity::Low,
            default => ComponentUpdateSeverity::High,
        };
    }

    private function extractFixVersionHint(string $affectedVersions): string
    {
        // Versucht aus `<4.16.2` die empfohlene gefixte Mindestversion zu extrahieren.
        if (preg_match_all('/<\s*v?(\d+\.\d+(?:\.\d+)?)/', $affectedVersions, $matches) > 0) {
            $candidates = [];
            foreach ($matches[1] as $ver) {
                $norm = SemverHelper::normalize($ver);
                if ($norm !== null) {
                    $candidates[] = $norm;
                }
            }

            if ($candidates !== []) {
                usort($candidates, static fn (string $a, string $b): int => SemverHelper::compare($b, $a));

                return $candidates[0];
            }
        }

        return mb_substr($this->sanitizeText($affectedVersions), 0, 64, 'UTF-8');
    }

    private function sanitizeHttpsUrl(string $raw): ?string
    {
        $trimmed = trim($raw);
        if ($trimmed === '' || strlen($trimmed) > 500 || preg_match('/[\x00-\x1F\x7F\s]/', $trimmed) === 1) {
            return null;
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts) || strtolower($parts['scheme'] ?? '') !== 'https') {
            return null;
        }

        if (!isset($parts['host']) || trim($parts['host']) === '') {
            return null;
        }

        return $trimmed;
    }

    private function sanitizeText(string $raw): string
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $raw);

        return is_string($cleaned) ? trim($cleaned) : '';
    }

    private function remainingSeconds(float $deadline): float
    {
        return max(0.0, $deadline - microtime(true));
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
