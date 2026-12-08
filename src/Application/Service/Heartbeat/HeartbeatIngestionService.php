<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Filter\PingFilterContext;
use App\Application\Service\Filter\PingFilterService;
use App\Application\Service\Metric\MetricEvaluationResult;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\RateLimiterService;
use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Entity\DeviceMetric;
use App\Domain\Entity\Ping;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\PingSignalType;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use Psr\Http\Message\StreamInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Zentrale Heartbeat-Ingestion-Pipeline für alle 5 Eingangsadapter (ADR-07, ADR-09, T4.1).
 *
 * Umgesetzte Sicherheits- & Architektur-Anforderungen (OWASP ASVS 5.0.0 V2.3.3, V2.4.1, V13.4.5, V15.2.3):
 * 1. Endpunkt-Toggle-Prüfung über `HeartbeatAdapterRegistry` / `app_settings` (deaktiviert -> 404).
 * 2. Strikte Body-Größenbegrenzung (Standard 10 KB, max. 64 KB): wahlweise UTF-8-sichere Kappung
 *    oder strikte Ablehnung (`413 Payload Too Large`) + Streaming-Reader gegen Memory-DoS.
 * 3. Gerätebezogenes Rate-Limiting (`ping_device:<id>`, Standard 30/Min -> `429 Too Many Requests`).
 * 4. Ping-Filter-Auswertung (`PingFilterService`: Only-POST, Absender-Allowlist, Keywords).
 * 5. Validierte Metrik-Speicherung (`device_metrics` + `devices.last_metrics_json`) & Schwellwert-Auswertung.
 * 6. Atomare Datenbank-Transaktion (`V2.3.3`) für Ping, Metriken & Geräte-Status inkl. Recovery-Event (`DOWN→UP`).
 * 7. Post-Commit-Benachrichtigung registrierter Listener (z. B. `NotificationDispatcher` in T5.1) mit Graceful Degradation.
 */
final class HeartbeatIngestionService
{
    public const int DEFAULT_MAX_BODY_BYTES = 10240;
    public const int MIN_MAX_BODY_BYTES = 256;
    public const int HARD_MAX_BODY_BYTES = 65536;
    public const int DEFAULT_RATE_LIMIT_PER_MINUTE = 30;
    public const int MAX_RATE_LIMIT_PER_MINUTE = 1000;
    public const int MAX_METRIC_TEXT_LENGTH = 255;
    public const int MAX_METRIC_UNIT_LENGTH = 32;
    public const int MAX_USER_AGENT_LENGTH = 255;
    public const int MAX_REMOTE_IP_LENGTH = 45;
    public const int MAX_RUN_ID_LENGTH = 64;

    /** @var list<HeartbeatTransitionListenerInterface> */
    private array $transitionListeners = [];

    /**
     * @param iterable<HeartbeatTransitionListenerInterface> $transitionListeners
     */
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly HeartbeatAdapterRegistry $adapterRegistry,
        private readonly SettingsService $settingsService,
        private readonly RateLimiterService $rateLimiter,
        private readonly PingFilterService $pingFilterService,
        private readonly MetricRuleService $metricRuleService,
        private readonly ScheduleService $scheduleService,
        private readonly DeviceService $deviceService,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger,
        iterable $transitionListeners = [],
    ) {
        foreach ($transitionListeners as $listener) {
            $this->transitionListeners[] = $listener;
        }
    }

    public function addTransitionListener(HeartbeatTransitionListenerInterface $listener): void
    {
        $this->transitionListeners[] = $listener;
    }

    /**
     * Liefert das aktuell konfigurierte Body-Größenlimit in Bytes (sicher geklemmt auf 256 B .. 64 KiB).
     */
    public function getMaxBodyBytes(): int
    {
        $configured = $this->settingsService->getInt(
            SettingsService::KEY_SECURITY_MAX_PING_BODY_BYTES,
            self::DEFAULT_MAX_BODY_BYTES,
        );

        return max(self::MIN_MAX_BODY_BYTES, min(self::HARD_MAX_BODY_BYTES, $configured));
    }

    /**
     * Liefert das konfigurierte Geräte-Rate-Limit (Pings pro Minute, Standard 30).
     */
    public function getRateLimitPerMinute(): int
    {
        $configured = $this->settingsService->getInt(
            SettingsService::KEY_SECURITY_PING_RATE_LIMIT,
            self::DEFAULT_RATE_LIMIT_PER_MINUTE,
        );

        return max(1, min(self::MAX_RATE_LIMIT_PER_MINUTE, $configured));
    }

    /**
     * Liest einen PSR-7-Request-Stream speichersicher mit harter Byte-Obergrenze ein (ASVS V2.4.1).
     *
     * Liest maximal `$limit + 1` Bytes, sodass übergroße Payloads niemals vollständig in den RAM gelangen.
     *
     * @return array{body: string, truncated: bool}
     */
    public function readBoundedBody(
        StreamInterface $stream,
        ?int $maxBytes = null,
        bool $rejectIfExceeded = false,
    ): array {
        $limit = $maxBytes !== null
            ? max(self::MIN_MAX_BODY_BYTES, min(self::HARD_MAX_BODY_BYTES, $maxBytes))
            : $this->getMaxBodyBytes();

        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $buffer = '';
        $targetBytes = $limit + 1;

        while (!$stream->eof() && strlen($buffer) < $targetBytes) {
            $remaining = $targetBytes - strlen($buffer);
            $chunk = $stream->read($remaining);
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
        }

        if (strlen($buffer) > $limit) {
            if ($rejectIfExceeded) {
                throw new HeartbeatPayloadTooLargeException($limit);
            }

            return [
                'body' => mb_strcut($buffer, 0, $limit, 'UTF-8'),
                'truncated' => true,
            ];
        }

        return [
            'body' => $buffer,
            'truncated' => false,
        ];
    }

    /**
     * Verarbeitet einen eingehenden Heartbeat durch die komplette Pipeline inkl. atomarer DB-Transaktion.
     */
    public function ingest(Device $device, HeartbeatPayload $payload): HeartbeatIngestionResult
    {
        // 1. Adapter-Toggle prüfen (deaktivierter Endpunkt -> 404, ASVS V13.4.5 / V15.2.3)
        $isAdapterEnabled = $this->adapterRegistry->has($payload->adapter)
            ? $this->adapterRegistry->isEnabled($payload->adapter)
            : $this->adapterRegistry->isSettingEnabled($payload->adapter);

        if (!$isAdapterEnabled) {
            throw new HeartbeatAdapterDisabledException();
        }

        $deviceId = $device->getId();
        if ($deviceId === null) {
            throw new InvalidArgumentException('Gerät muss vor der Heartbeat-Verarbeitung persistiert sein.');
        }

        $utcNow = ($payload->receivedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        // 2. Body-Größenlimit durchsetzen (Standard 10 KB: kappen oder strikt ablehnen mit 413)
        $maxBodyBytes = $this->getMaxBodyBytes();
        $boundedBody = null;
        $bodyTruncated = false;

        if ($payload->rawBody !== null) {
            if (strlen($payload->rawBody) > $maxBodyBytes) {
                if ($payload->rejectOversizedBody) {
                    throw new HeartbeatPayloadTooLargeException($maxBodyBytes);
                }
                $boundedBody = mb_strcut($payload->rawBody, 0, $maxBodyBytes, 'UTF-8');
                $bodyTruncated = true;
            } else {
                $boundedBody = $payload->rawBody;
            }
        }

        // 3. Geräte-Rate-Limit prüfen (Standard 30/Min/Gerät -> HTTP 429, ASVS V2.4.1)
        $rateLimit = $this->rateLimiter->consume(
            bucketKey: 'ping_device:' . $deviceId,
            maxAttempts: $this->getRateLimitPerMinute(),
            windowSeconds: 60,
            lockSeconds: null,
            now: $utcNow,
        );

        if (!$rateLimit->allowed) {
            $this->auditLogger->log(
                eventType: 'heartbeat.rate_limited',
                severity: AuditSeverity::Warning,
                actorUserId: null,
                ipAddress: $this->sanitizeRemoteIp($payload->remoteIp),
                targetType: 'device',
                targetId: (string) $deviceId,
                details: [
                    'adapter' => $payload->adapter->value,
                    'attempts' => $rateLimit->attempts,
                    'retry_after' => $rateLimit->retryAfterSeconds,
                ],
                occurredAt: $utcNow,
            );

            throw new HeartbeatRateLimitException($rateLimit->retryAfterSeconds);
        }

        // 4. Eingabefelder & Metriken validieren (ASVS V2.2.1, V2.3.2)
        if ($payload->durationMs !== null && $payload->durationMs < 0) {
            throw new HeartbeatValidationException(['duration_ms darf nicht negativ sein.']);
        }

        $validatedMetrics = $this->validateAndNormalizeMetrics($payload->metrics);
        $cleanRunId = $this->sanitizeRunId($payload->runId);
        $cleanRemoteIp = $this->sanitizeRemoteIp($payload->remoteIp);
        $cleanUserAgent = $this->sanitizeUserAgent($payload->userAgent);
        $cleanBodyExcerpt = $this->sanitizeBodyExcerpt($boundedBody);

        // 5. Ping-Filter-Regeln anwenden (T3.4)
        $filterResult = $this->pingFilterService->evaluateForDevice(
            $device,
            new PingFilterContext(
                requestedSignal: $payload->signal,
                httpMethod: $payload->httpMethod,
                subject: $payload->subject,
                body: $boundedBody,
                senderEmail: $payload->senderEmail,
                isEmail: $payload->isEmail,
            ),
        );
        $effectiveSignal = $filterResult->signal;

        // 6. Laufzeit berechnen (`duration_ms` aus explizitem Wert, `run_id` oder offenem `/start`)
        $resolvedDurationMs = $this->resolveDurationMs($device, $effectiveSignal, $payload->durationMs, $cleanRunId, $utcNow);

        // 7. Atomare Transaktion für Ping, Metriken & Status-Übergang (ASVS V2.3.3)
        /** @var HeartbeatIngestionResult $result */
        $result = $this->entityManager->wrapInTransaction(function () use (
            $device,
            $payload,
            $effectiveSignal,
            $filterResult,
            $resolvedDurationMs,
            $cleanRemoteIp,
            $cleanUserAgent,
            $cleanBodyExcerpt,
            $cleanRunId,
            $validatedMetrics,
            $bodyTruncated,
            $utcNow,
        ): HeartbeatIngestionResult {
            $previousStatus = $device->getStatus();
            $shouldPersistMetrics = $validatedMetrics !== []
                && ($effectiveSignal === PingSignalType::Success || $effectiveSignal === PingSignalType::Fail);

            $metricsJson = $shouldPersistMetrics ? $this->encodeMetricsSnapshot($validatedMetrics, $utcNow) : null;

            $ping = new Ping(
                device: $device,
                adapter: $payload->adapter,
                signalType: $effectiveSignal,
                exitCode: $payload->exitCode,
                durationMs: $resolvedDurationMs,
                remoteIp: $cleanRemoteIp,
                userAgent: $cleanUserAgent,
                bodyExcerpt: $cleanBodyExcerpt,
                metricsJson: $metricsJson,
                runId: $cleanRunId,
                receivedAt: $utcNow,
            );
            $this->entityManager->persist($ping);

            $metricsStoredCount = 0;
            if ($shouldPersistMetrics) {
                foreach ($validatedMetrics as $metric) {
                    $entityMetric = new DeviceMetric(
                        device: $device,
                        ping: $ping,
                        metricKey: $metric->key,
                        valueNumeric: $metric->numericValue,
                        valueText: $metric->textValue,
                        unit: $metric->unit,
                        recordedAt: $utcNow,
                    );
                    $this->entityManager->persist($entityMetric);
                    $metricsStoredCount++;
                }

                $device->setLastMetricsJson($metricsJson);
            }

            $metricEvaluation = new MetricEvaluationResult([], null, DeviceStatus::Up);
            $transitionEvent = null;
            $isPaused = $this->deviceService->isEffectivelyPaused($device, $utcNow);

            if ($effectiveSignal === PingSignalType::Success) {
                if ($validatedMetrics !== []) {
                    $metricEvaluation = $this->metricRuleService->evaluateForDevice($device, $validatedMetrics);
                }

                $device->setLastPingAt($utcNow);
                $device->setNextDueAt($this->scheduleService->calculateNextDueAtForDevice($device, $utcNow));

                if (!$isPaused) {
                    $targetStatus = $metricEvaluation->resultingStatus;
                    $device->updateStatus($targetStatus, $utcNow);
                    $transitionEvent = $this->buildSuccessTransitionEvent(
                        $device,
                        $ping,
                        $previousStatus,
                        $targetStatus,
                        $metricEvaluation,
                        $utcNow,
                    );
                }
            } elseif ($effectiveSignal === PingSignalType::Fail) {
                $device->setLastPingAt($utcNow);
                $device->setNextDueAt($this->scheduleService->calculateNextDueAtForDevice($device, $utcNow));

                if (!$isPaused) {
                    $device->updateStatus(DeviceStatus::Down, $utcNow);
                    if ($previousStatus !== DeviceStatus::Down) {
                        $transitionEvent = new HeartbeatStatusTransitionEvent(
                            device: $device,
                            ping: $ping,
                            previousStatus: $previousStatus,
                            newStatus: DeviceStatus::Down,
                            reason: HeartbeatStatusTransitionEvent::REASON_PING_FAIL,
                            isRecovery: false,
                            metricMatches: [],
                            occurredAt: $utcNow,
                        );
                    }
                }
            } elseif ($effectiveSignal === PingSignalType::Start) {
                $device->setLastStartAt($utcNow);

                // Ist das Gerät bereits DOWN, bleibt der Status DOWN, damit der nachfolgende
                // Success-Ping zuverlässig das DOWN→UP Recovery-Event auslöst (analog healthchecks.io).
                if (!$isPaused && $previousStatus !== DeviceStatus::Down) {
                    $device->updateStatus(DeviceStatus::Started, $utcNow);
                    $device->setNextDueAt($utcNow->modify('+' . max(0, $device->getGraceSeconds()) . ' seconds'));
                }
            }
            // Bei `Log` und `Ignored` wird nur der Ping protokolliert (kein Status-/Schedule-Wechsel).

            $this->entityManager->flush();

            return new HeartbeatIngestionResult(
                ping: $ping,
                device: $device,
                effectiveSignal: $effectiveSignal,
                filterResult: $filterResult,
                metricEvaluation: $metricEvaluation,
                previousStatus: $previousStatus,
                newStatus: $device->getStatus(),
                transitionEvent: $transitionEvent,
                bodyTruncated: $bodyTruncated,
                metricsStoredCount: $metricsStoredCount,
            );
        });

        // 8. Nach erfolgreichem Commit Listener informieren (Graceful Degradation bei Listener-Fehlern)
        if ($result->transitionEvent !== null) {
            $this->dispatchTransitionEvent($result->transitionEvent);
        }

        return $result;
    }

    private function buildSuccessTransitionEvent(
        Device $device,
        Ping $ping,
        DeviceStatus $previousStatus,
        DeviceStatus $targetStatus,
        MetricEvaluationResult $metricEvaluation,
        DateTimeImmutable $utcNow,
    ): ?HeartbeatStatusTransitionEvent {
        if ($targetStatus === DeviceStatus::Up) {
            // Recovery-Event bei Rückkehr aus DOWN oder WARNING nach UP (nicht bei Erst-Ping NEW→UP)
            if ($previousStatus === DeviceStatus::Down || $previousStatus === DeviceStatus::Warning) {
                return new HeartbeatStatusTransitionEvent(
                    device: $device,
                    ping: $ping,
                    previousStatus: $previousStatus,
                    newStatus: DeviceStatus::Up,
                    reason: HeartbeatStatusTransitionEvent::REASON_PING_RECOVERY,
                    isRecovery: true,
                    metricMatches: [],
                    occurredAt: $utcNow,
                );
            }

            return null;
        }

        if ($targetStatus === DeviceStatus::Warning && $previousStatus !== DeviceStatus::Warning) {
            return new HeartbeatStatusTransitionEvent(
                device: $device,
                ping: $ping,
                previousStatus: $previousStatus,
                newStatus: DeviceStatus::Warning,
                reason: HeartbeatStatusTransitionEvent::REASON_METRIC_WARNING,
                isRecovery: false,
                metricMatches: $metricEvaluation->matches,
                occurredAt: $utcNow,
            );
        }

        if ($targetStatus === DeviceStatus::Down && $previousStatus !== DeviceStatus::Down) {
            return new HeartbeatStatusTransitionEvent(
                device: $device,
                ping: $ping,
                previousStatus: $previousStatus,
                newStatus: DeviceStatus::Down,
                reason: HeartbeatStatusTransitionEvent::REASON_METRIC_DOWN,
                isRecovery: false,
                metricMatches: $metricEvaluation->matches,
                occurredAt: $utcNow,
            );
        }

        return null;
    }

    private function dispatchTransitionEvent(HeartbeatStatusTransitionEvent $event): void
    {
        foreach ($this->transitionListeners as $listener) {
            try {
                $listener->onStatusTransition($event);
            } catch (Throwable $exception) {
                $this->logger->error('Fehler im Heartbeat-Transition-Listener.', [
                    'device_id' => $event->device->getId(),
                    'previous_status' => $event->previousStatus->value,
                    'new_status' => $event->newStatus->value,
                    'exception' => $exception::class,
                ]);
            }
        }
    }

    /**
     * @param list<MetricValue> $metrics
     *
     * @return list<MetricValue>
     */
    private function validateAndNormalizeMetrics(array $metrics): array
    {
        if ($metrics === []) {
            return [];
        }

        if (count($metrics) > MetricRuleService::MAX_METRICS_PER_PING) {
            throw new HeartbeatValidationException([
                sprintf('Maximal %d Metriken pro Ping zulässig.', MetricRuleService::MAX_METRICS_PER_PING),
            ]);
        }

        $errors = [];
        /** @var array<string, MetricValue> $deduped */
        $deduped = [];

        foreach ($metrics as $metric) {
            $key = trim($metric->key);
            if (preg_match(MetricRuleService::METRIC_KEY_PATTERN, $key) !== 1) {
                $errors[] = 'Ungültiger Metrik-Schlüssel (erlaubt: 1–64 Zeichen a-z, A-Z, 0-9, Punkt, Unterstrich, Bindestrich).';
                continue;
            }

            $numericValue = $metric->numericValue;
            if ($numericValue !== null) {
                if (!is_finite($numericValue)) {
                    $errors[] = sprintf('Metrik "%s" enthält eine ungültige Fließkommazahl.', $key);
                    continue;
                }
                if ($numericValue === 0.0) {
                    $numericValue = 0.0;
                }
            }

            $textValue = $metric->textValue;
            if ($textValue !== null) {
                if (str_contains($textValue, "\0")) {
                    $errors[] = sprintf('Metrik "%s" enthält unzulässige NUL-Bytes.', $key);
                    continue;
                }
                if (mb_strlen($textValue, 'UTF-8') > self::MAX_METRIC_TEXT_LENGTH) {
                    $errors[] = sprintf(
                        'Textwert der Metrik "%s" darf maximal %d Zeichen lang sein.',
                        $key,
                        self::MAX_METRIC_TEXT_LENGTH,
                    );
                    continue;
                }
            }

            if ($numericValue === null && $textValue === null) {
                $errors[] = sprintf('Metrik "%s" besitzt weder einen numerischen noch einen Textwert.', $key);
                continue;
            }

            $unit = $metric->unit !== null ? trim($metric->unit) : null;
            if ($unit === '') {
                $unit = null;
            }
            if ($unit !== null) {
                if (preg_match('/[\x00-\x1F\x7F]/', $unit) === 1 || mb_strlen($unit, 'UTF-8') > self::MAX_METRIC_UNIT_LENGTH) {
                    $errors[] = sprintf(
                        'Einheit der Metrik "%s" ist ungültig oder zu lang (max. %d Zeichen).',
                        $key,
                        self::MAX_METRIC_UNIT_LENGTH,
                    );
                    continue;
                }
            }

            $deduped[$key] = new MetricValue($key, $numericValue, $textValue, $unit);
        }

        if ($errors !== []) {
            throw new HeartbeatValidationException($errors);
        }

        return array_values($deduped);
    }

    private function resolveDurationMs(
        Device $device,
        PingSignalType $effectiveSignal,
        ?int $explicitDurationMs,
        ?string $runId,
        DateTimeImmutable $utcNow,
    ): ?int {
        if ($explicitDurationMs !== null) {
            return $explicitDurationMs;
        }

        if ($effectiveSignal !== PingSignalType::Success && $effectiveSignal !== PingSignalType::Fail) {
            return null;
        }

        // 1. Präzise Zuordnung über `run_id` (`rid`, analog healthchecks.io)
        if ($runId !== null) {
            $startPing = $this->entityManager->createQueryBuilder()
                ->select('p')
                ->from(Ping::class, 'p')
                ->where('p.device = :device')
                ->andWhere('p.signalType = :signal')
                ->andWhere('p.runId = :runId')
                ->setParameter('device', $device)
                ->setParameter('signal', PingSignalType::Start)
                ->setParameter('runId', $runId)
                ->orderBy('p.receivedAt', 'DESC')
                ->addOrderBy('p.id', 'DESC')
                ->setMaxResults(1)
                ->getQuery()
                ->getOneOrNullResult();

            if ($startPing instanceof Ping) {
                return $this->diffMilliseconds($startPing->getReceivedAt(), $utcNow);
            }
        }

        // 2. Fallback auf offenes `/start` (nur wenn nach dem letzten regulären Ping gestartet)
        $lastStartAt = $device->getLastStartAt();
        if ($lastStartAt !== null) {
            $lastPingAt = $device->getLastPingAt();
            if ($lastPingAt === null || $lastStartAt > $lastPingAt) {
                return $this->diffMilliseconds($lastStartAt, $utcNow);
            }
        }

        return null;
    }

    private function diffMilliseconds(DateTimeImmutable $start, DateTimeImmutable $end): int
    {
        $startUtc = $start->setTimezone(new DateTimeZone('UTC'));
        $endUtc = $end->setTimezone(new DateTimeZone('UTC'));

        $diffSeconds = ((float) $endUtc->format('U.u')) - ((float) $startUtc->format('U.u'));

        return max(0, (int) round($diffSeconds * 1000.0));
    }

    /**
     * @param list<MetricValue> $metrics
     */
    private function encodeMetricsSnapshot(array $metrics, DateTimeImmutable $recordedAt): ?string
    {
        $snapshot = [];
        $iso = $recordedAt->format('Y-m-d\TH:i:s\Z');

        foreach ($metrics as $metric) {
            $snapshot[$metric->key] = [
                'value_numeric' => $metric->numericValue,
                'value_text' => $metric->textValue,
                'unit' => $metric->unit,
                'recorded_at' => $iso,
            ];
        }

        $encoded = json_encode($snapshot, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : null;
    }

    private function sanitizeRunId(?string $runId): ?string
    {
        if ($runId === null) {
            return null;
        }

        $trimmed = trim($runId);
        if ($trimmed === '') {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return null;
        }

        return substr($trimmed, 0, self::MAX_RUN_ID_LENGTH);
    }

    private function sanitizeRemoteIp(?string $remoteIp): ?string
    {
        if ($remoteIp === null) {
            return null;
        }

        $trimmed = trim($remoteIp);
        if ($trimmed === '' || preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return null;
        }

        return substr($trimmed, 0, self::MAX_REMOTE_IP_LENGTH);
    }

    private function sanitizeUserAgent(?string $userAgent): ?string
    {
        if ($userAgent === null) {
            return null;
        }

        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $userAgent);
        if (!is_string($cleaned)) {
            return null;
        }

        $trimmed = trim($cleaned);
        if ($trimmed === '') {
            return null;
        }

        return mb_substr($trimmed, 0, self::MAX_USER_AGENT_LENGTH, 'UTF-8');
    }

    private function sanitizeBodyExcerpt(?string $body): ?string
    {
        if ($body === null || $body === '') {
            return null;
        }

        // NUL-Bytes entfernen, übrige druckbare Zeilenumbrüche für Log-Auszüge erhalten
        return str_replace("\0", '', $body);
    }
}
