<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

use App\Application\Service\Device\DeviceService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\ImapClientException;
use App\Infrastructure\Mail\ImapClientInterface;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\ImapMessage;
use Closure;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * E-Mail-Heartbeat-Polling-Service über TLS-gesichertes IMAP (ADR-07, ADR-11, T4.6).
 *
 * Umgesetzte Sicherheits- & Betriebs-Anforderungen (OWASP ASVS 5.0.0 V1.3.11, V12.3.1, V12.3.2, V15.2.2, V16.5.2):
 * - Strikte TLS-Verbindung ohne Klartext-Fallback (`ImapConnectionConfig` + `NativeTlsImapClient`)
 * - Hartes Zeitbudget (max. 5 Sekunden) & Batch-Limit (max. 20 Mails pro Durchlauf)
 * - Geräte-Zuordnung über Plus-Adressierung (`hb+<token|uuid>@...`) in Empfänger-Headern ODER Betreff-Token
 *   (`[hb:<token>]`, `hb:<token>`, `[<uuid>]` bzw. UUIDv4 im Betreff)
 * - Absender-Whitelist & Subject/Body-Filter-Regeln werden über `HeartbeatIngestionService` + `PingFilterService`
 *   erzwungen (unbekannte/nicht zugelassene Absender werden sicher als `ignored` behandelt)
 * - Graceful Degradation (`V16.5.2`): IMAP-/TLS-/Timeout-Fehler lassen den Cron-Lauf niemals abstürzen
 */
final readonly class ImapPollingService
{
    public const int DEFAULT_TIMEOUT_SECONDS = ImapConnectionConfig::DEFAULT_TIMEOUT_SECONDS;
    public const int MAX_BATCH_SIZE = ImapConnectionConfig::MAX_MESSAGES_LIMIT;

    private const string UUID_V4_FRAGMENT = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}';
    private const string TOKEN_FRAGMENT = '[A-Za-z0-9_-]{22,64}';

    /** @var Closure(): float */
    private Closure $monotonicClock;

    /**
     * @param (callable(): float)|null $monotonicClock Optionaler Zeitgeber für deterministische Timeout-Tests
     */
    public function __construct(
        private ImapClientInterface $imapClient,
        private SettingsService $settingsService,
        private DeviceService $deviceService,
        private HeartbeatIngestionService $ingestionService,
        private AuditLogger $auditLogger,
        private LoggerInterface $logger,
        ?callable $monotonicClock = null,
    ) {
        $this->monotonicClock = $monotonicClock !== null
            ? $monotonicClock(...)
            : static fn (): float => microtime(true);
    }

    /**
     * Führt einen zeitlich und mengenmäßig begrenzten IMAP-Abruf aus (für `/cron/run`, T5.5).
     */
    public function poll(
        ?DateTimeImmutable $now = null,
        ?int $maxMessages = null,
        ?int $timeoutSeconds = null,
    ): ImapPollResult {
        $startedAt = ($this->monotonicClock)();

        if (!$this->settingsService->getBool(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, false)) {
            return new ImapPollResult(ImapPollResult::STATUS_DISABLED);
        }

        $effectiveTimeout = max(1, min(self::DEFAULT_TIMEOUT_SECONDS, $timeoutSeconds ?? self::DEFAULT_TIMEOUT_SECONDS));
        $effectiveLimit = max(1, min(self::MAX_BATCH_SIZE, $maxMessages ?? self::MAX_BATCH_SIZE));

        $configResult = $this->loadConfigFromSettings($effectiveTimeout, $effectiveLimit);
        if ($configResult['status'] !== null) {
            return new ImapPollResult(
                status: $configResult['status'],
                durationMs: $this->elapsedMs($startedAt),
                errorMessage: $configResult['error'],
            );
        }

        $config = $configResult['config'];
        if (!$config instanceof ImapConnectionConfig) {
            return new ImapPollResult(
                status: ImapPollResult::STATUS_ERROR,
                durationMs: $this->elapsedMs($startedAt),
                errorMessage: 'IMAP-Konfiguration konnte nicht geladen werden.',
            );
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $deadline = $startedAt + (float) $effectiveTimeout;

        $fetchedCount = 0;
        $processedCount = 0;
        $ignoredCount = 0;
        $unmatchedCount = 0;
        $errorCount = 0;
        $timedOut = false;

        try {
            $this->imapClient->connect($config);
            $messages = $this->imapClient->fetchUnseenMessages($effectiveLimit, $deadline);

            // Harte Absicherung gegen fehlerhafte Clients: niemals mehr als Batch-Limit verarbeiten
            if (count($messages) > $effectiveLimit) {
                $messages = array_slice($messages, 0, $effectiveLimit);
            }
            $fetchedCount = count($messages);

            foreach ($messages as $message) {
                if (($this->monotonicClock)() >= $deadline) {
                    $timedOut = true;
                    break;
                }

                $outcome = $this->processMessage($message, $utcNow);
                match ($outcome) {
                    'processed' => $processedCount++,
                    'ignored' => $ignoredCount++,
                    'unmatched' => $unmatchedCount++,
                    default => $errorCount++,
                };
            }
        } catch (ImapClientException $exception) {
            $this->handleImapFailure($exception, $utcNow);

            return new ImapPollResult(
                status: $exception->isTimeout ? ImapPollResult::STATUS_TIMEOUT : ImapPollResult::STATUS_ERROR,
                fetchedCount: $fetchedCount,
                processedCount: $processedCount,
                ignoredCount: $ignoredCount,
                unmatchedCount: $unmatchedCount,
                errorCount: $errorCount + 1,
                durationMs: $this->elapsedMs($startedAt),
                errorMessage: $exception->getMessage(),
            );
        } catch (Throwable $exception) {
            $this->logger->error('Unerwarteter Fehler beim IMAP-Polling.', [
                'exception' => $exception::class,
            ]);

            return new ImapPollResult(
                status: ImapPollResult::STATUS_ERROR,
                fetchedCount: $fetchedCount,
                processedCount: $processedCount,
                ignoredCount: $ignoredCount,
                unmatchedCount: $unmatchedCount,
                errorCount: $errorCount + 1,
                durationMs: $this->elapsedMs($startedAt),
                errorMessage: 'Unerwarteter Fehler beim IMAP-Abruf.',
            );
        } finally {
            try {
                $this->imapClient->disconnect();
            } catch (Throwable) {
                // Beim Trennen keine Folgeausnahme werfen
            }
        }

        return new ImapPollResult(
            status: $timedOut ? ImapPollResult::STATUS_TIMEOUT : ImapPollResult::STATUS_OK,
            fetchedCount: $fetchedCount,
            processedCount: $processedCount,
            ignoredCount: $ignoredCount,
            unmatchedCount: $unmatchedCount,
            errorCount: $errorCount,
            durationMs: $this->elapsedMs($startedAt),
            errorMessage: $timedOut ? 'IMAP-Zeitbudget während der Verarbeitung erreicht.' : null,
        );
    }

    /**
     * Testet eine IMAP-Verbindung für das Admin-Einstellungs-UI (T6.5) ohne Mails zu verändern.
     *
     * @return array{ok: bool, error: ?string}
     */
    public function testConnection(ImapConnectionConfig $config): array
    {
        try {
            $this->imapClient->connect($config);

            return ['ok' => true, 'error' => null];
        } catch (ImapClientException $exception) {
            return ['ok' => false, 'error' => $exception->getMessage()];
        } catch (Throwable) {
            return ['ok' => false, 'error' => 'IMAP-Verbindungstest fehlgeschlagen.'];
        } finally {
            try {
                $this->imapClient->disconnect();
            } catch (Throwable) {
                // Ignorieren
            }
        }
    }

    /**
     * Löst das Zielgerät anhand von Plus-Adressierung (`hb+<token>@...`) oder Betreff-Token auf.
     */
    public function resolveDeviceFromMessage(ImapMessage $message): ?Device
    {
        // 1. Plus-Adressierung in Empfänger-Headern (`To`, `Delivered-To`, `X-Original-To`, `Envelope-To`)
        $plusPattern = '/\+(' . self::UUID_V4_FRAGMENT . '|' . self::TOKEN_FRAGMENT . ')@[A-Za-z0-9.-]+/';
        foreach ($message->recipients as $recipientHeader) {
            if (preg_match('/[\r\n\x00]/', $recipientHeader) === 1) {
                continue;
            }
            if (preg_match_all($plusPattern, $recipientHeader, $matches) > 0) {
                foreach ($matches[1] as $candidate) {
                    $device = $this->findDeviceByCandidate($candidate);
                    if ($device instanceof Device) {
                        return $device;
                    }
                }
            }
        }

        // 2. Betreff-Token: `[hb:<token>]`, `hb:<token>`, `[<token>]` oder alleinstehende UUIDv4
        $subject = $this->sanitizeSingleLine($message->subject);
        if ($subject !== '') {
            $subjectPatterns = [
                '/\[(?:hb:)?(' . self::UUID_V4_FRAGMENT . '|' . self::TOKEN_FRAGMENT . ')\]/i',
                '/\bhb:(' . self::UUID_V4_FRAGMENT . '|' . self::TOKEN_FRAGMENT . ')\b/i',
                '/\b(' . self::UUID_V4_FRAGMENT . ')\b/i',
            ];

            foreach ($subjectPatterns as $pattern) {
                if (preg_match_all($pattern, $subject, $matches) > 0) {
                    foreach ($matches[1] as $candidate) {
                        $device = $this->findDeviceByCandidate($candidate);
                        if ($device instanceof Device) {
                            return $device;
                        }
                    }
                }
            }
        }

        return null;
    }

    private function processMessage(ImapMessage $message, DateTimeImmutable $utcNow): string
    {
        $device = $this->resolveDeviceFromMessage($message);
        if (!$device instanceof Device) {
            $this->safeMarkAsSeen($message->uid);

            return 'unmatched';
        }

        $cleanSubject = $this->sanitizeSingleLine($message->subject);
        $cleanBody = str_replace(["\r\n", "\r", "\0"], ["\n", "\n", ''], $message->body);

        $payload = new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Email,
            signal: PingSignalType::Success,
            subject: $cleanSubject,
            rawBody: $cleanBody !== '' ? $cleanBody : null,
            senderEmail: $message->from,
            isEmail: true,
            rejectOversizedBody: false,
            receivedAt: $utcNow,
        );

        try {
            $result = $this->ingestionService->ingest($device, $payload);
            $this->safeMarkAsSeen($message->uid);

            return $result->effectiveSignal === PingSignalType::Ignored ? 'ignored' : 'processed';
        } catch (HeartbeatRateLimitException) {
            // Bei Rate-Limit Mail als gesehen markieren oder überspringen ohne den gesamten Batch abzubrechen
            $this->safeMarkAsSeen($message->uid);

            return 'error';
        } catch (HeartbeatAdapterDisabledException) {
            return 'error';
        } catch (Throwable $exception) {
            $this->logger->error('Fehler bei der Verarbeitung einer E-Mail-Heartbeat-Nachricht.', [
                'device_id' => $device->getId(),
                'exception' => $exception::class,
            ]);

            return 'error';
        }
    }

    private function findDeviceByCandidate(string $candidate): ?Device
    {
        if (preg_match('/^' . self::UUID_V4_FRAGMENT . '$/i', $candidate) === 1) {
            return $this->deviceService->findByPingUuid($candidate);
        }

        return $this->deviceService->findByPingToken($candidate);
    }

    private function safeMarkAsSeen(string $uid): void
    {
        try {
            $this->imapClient->markAsSeen($uid);
        } catch (Throwable $exception) {
            $this->logger->warning('IMAP-Nachricht konnte nicht als gelesen markiert werden.', [
                'exception' => $exception::class,
            ]);
        }
    }

    /**
     * @return array{config: ?ImapConnectionConfig, status: ?string, error: ?string}
     */
    private function loadConfigFromSettings(int $timeoutSeconds, int $maxMessages): array
    {
        $host = trim($this->settingsService->get(SettingsService::KEY_IMAP_HOST) ?? '');
        $username = trim($this->settingsService->get(SettingsService::KEY_IMAP_USERNAME) ?? '');
        $password = $this->settingsService->get(SettingsService::KEY_IMAP_PASSWORD) ?? '';

        if ($host === '' || $username === '' || $password === '') {
            return [
                'config' => null,
                'status' => ImapPollResult::STATUS_NOT_CONFIGURED,
                'error' => 'IMAP-Zugangsdaten sind nicht vollständig konfiguriert.',
            ];
        }

        $port = $this->settingsService->getInt(SettingsService::KEY_IMAP_PORT, ImapConnectionConfig::DEFAULT_PORT);
        $encryption = $this->settingsService->get(SettingsService::KEY_IMAP_ENCRYPTION, ImapConnectionConfig::ENCRYPTION_SSL) ?? ImapConnectionConfig::ENCRYPTION_SSL;
        $folder = $this->settingsService->get(SettingsService::KEY_IMAP_FOLDER, 'INBOX') ?? 'INBOX';

        try {
            $config = new ImapConnectionConfig(
                host: $host,
                port: $port,
                encryption: $encryption,
                username: $username,
                password: $password,
                folder: $folder,
                timeoutSeconds: $timeoutSeconds,
                maxMessages: $maxMessages,
            );
        } catch (InvalidArgumentException $exception) {
            $this->logger->error('Ungültige IMAP-Konfiguration abgelehnt.', [
                'reason' => $exception->getMessage(),
            ]);

            return [
                'config' => null,
                'status' => ImapPollResult::STATUS_ERROR,
                'error' => $exception->getMessage(),
            ];
        }

        return ['config' => $config, 'status' => null, 'error' => null];
    }

    private function handleImapFailure(ImapClientException $exception, DateTimeImmutable $utcNow): void
    {
        $this->logger->warning('IMAP-Abruf fehlgeschlagen (Graceful Degradation).', [
            'is_timeout' => $exception->isTimeout,
            'message' => $exception->getMessage(),
        ]);

        $this->auditLogger->log(
            eventType: $exception->isTimeout ? 'imap.poll_timeout' : 'imap.poll_failed',
            severity: AuditSeverity::Warning,
            actorUserId: null,
            ipAddress: null,
            targetType: 'imap',
            targetId: null,
            details: [
                'is_timeout' => $exception->isTimeout,
                'error' => $exception->getMessage(),
            ],
            occurredAt: $utcNow,
        );
    }

    private function sanitizeSingleLine(string $value): string
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? trim($cleaned) : '';
    }

    private function elapsedMs(float $startedAt): int
    {
        return max(0, (int) round((($this->monotonicClock)() - $startedAt) * 1000.0));
    }
}
