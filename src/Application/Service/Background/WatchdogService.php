<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

use App\Application\Service\SettingsService;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Outbound-Watchdog-Heartbeat zur Selbstüberwachung der Monitoring-Instanz (ADR-10, ADR-11, T5.4).
 *
 * Sendet in konfigurierbarem Intervall einen HTTPS-GET-Ping über `SafeHttpClient` an einen externen
 * Watchdog-Dienst (z. B. healthchecks.io). Durch `SafeHttpClient` sind HTTPS-Zwang, SSRF-Schutz,
 * Zertifikatsprüfung und Redirect-Verbot automatisch durchgesetzt (OWASP ASVS V1.3.6, V12.3.1, V15.3.2, V16.5.2).
 */
final readonly class WatchdogService
{
    private const int DEFAULT_INTERVAL_MINUTES = 5;
    private const int MIN_INTERVAL_MINUTES = 1;
    private const int MAX_INTERVAL_MINUTES = 1440;

    public function __construct(
        private SettingsService $settingsService,
        private SafeHttpClientInterface $httpClient,
        private LoggerInterface $logger,
    ) {
    }

    /**
     * Sendet den konfigurierten Watchdog-Ping, sofern aktiviert und das Intervall abgelaufen ist.
     */
    public function pingIfDue(?DateTimeImmutable $now = null, bool $force = false): WatchdogPingResult
    {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        if (!$force && !$this->settingsService->getBool(SettingsService::KEY_WATCHDOG_ENABLED, false)) {
            return new WatchdogPingResult(attempted: false, succeeded: false, skippedReason: 'disabled');
        }

        $url = trim($this->settingsService->get(SettingsService::KEY_WATCHDOG_URL) ?? '');
        if ($url === '') {
            return new WatchdogPingResult(attempted: false, succeeded: false, skippedReason: 'missing_url');
        }

        if (!$force) {
            $intervalMinutes = max(
                self::MIN_INTERVAL_MINUTES,
                min(
                    self::MAX_INTERVAL_MINUTES,
                    $this->settingsService->getInt(SettingsService::KEY_WATCHDOG_INTERVAL_MINUTES, self::DEFAULT_INTERVAL_MINUTES),
                ),
            );

            $lastPingRaw = trim($this->settingsService->get(SettingsService::KEY_WATCHDOG_LAST_PING_AT) ?? '');
            if ($lastPingRaw !== '') {
                try {
                    $lastPingAt = (new DateTimeImmutable($lastPingRaw, new DateTimeZone('UTC')))
                        ->setTimezone(new DateTimeZone('UTC'));
                    if (($utcNow->getTimestamp() - $lastPingAt->getTimestamp()) < ($intervalMinutes * 60)) {
                        return new WatchdogPingResult(
                            attempted: false,
                            succeeded: false,
                            skippedReason: 'interval_not_elapsed',
                        );
                    }
                } catch (Throwable) {
                    // Ungültiger Zeitstempel in DB -> Ping sicherheitshalber ausführen
                }
            }
        }

        $result = $this->executePing($url);
        if ($result->succeeded) {
            $this->settingsService->set(
                SettingsService::KEY_WATCHDOG_LAST_PING_AT,
                $utcNow->format('Y-m-d\TH:i:s\Z'),
            );
        }

        return $result;
    }

    /**
     * Führt einen einmaligen Test-Ping an eine gegebene HTTPS-Watchdog-URL aus (z. B. Admin-Test-Button in T6.5).
     */
    public function testUrl(string $url): WatchdogPingResult
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            return new WatchdogPingResult(
                attempted: false,
                succeeded: false,
                errorMessage: 'Watchdog-URL darf nicht leer sein.',
            );
        }

        return $this->executePing($trimmed);
    }

    private function executePing(string $url): WatchdogPingResult
    {
        $hostHint = $this->extractSafeHostHint($url);

        try {
            $response = $this->httpClient->get(
                url: $url,
                headers: ['Accept' => 'text/plain, application/json'],
                allowedHosts: null,
            );
        } catch (SafeHttpException $exception) {
            $safeMessage = str_replace($url, '[REDACTED]', $exception->getMessage());
            $this->logger->warning('watchdog.ping_failed', [
                'host' => $hostHint,
                'reason' => $safeMessage,
            ]);

            return new WatchdogPingResult(
                attempted: true,
                succeeded: false,
                errorMessage: $safeMessage,
            );
        } catch (Throwable $exception) {
            $this->logger->error('watchdog.ping_unexpected_error', [
                'host' => $hostHint,
                'error_class' => $exception::class,
            ]);

            return new WatchdogPingResult(
                attempted: true,
                succeeded: false,
                errorMessage: 'Watchdog-Ping fehlgeschlagen.',
            );
        }

        if (!$response->isSuccessful()) {
            $this->logger->warning('watchdog.ping_http_error', [
                'host' => $hostHint,
                'status_code' => $response->statusCode,
            ]);

            return new WatchdogPingResult(
                attempted: true,
                succeeded: false,
                statusCode: $response->statusCode,
                errorMessage: sprintf('Watchdog-Ziel antwortete mit HTTP %d.', $response->statusCode),
            );
        }

        return new WatchdogPingResult(
            attempted: true,
            succeeded: true,
            statusCode: $response->statusCode,
        );
    }

    private function extractSafeHostHint(string $url): string
    {
        $parsed = parse_url($url);
        if (!is_array($parsed) || !isset($parsed['host']) || trim($parsed['host']) === '') {
            return '[invalid-url]';
        }

        return strtolower(trim($parsed['host']));
    }
}
