<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 5 – Gotify (Self-Hosted über `SafeHttpClient`, T5.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.3: Sicheres UTF-8-JSON-Encoding über `SafeHttpClient::postJson()`
 * - V1.3.6 / V12.3.1 / V15.3.2: Ausschließlich HTTPS, SSRF-Filter für private/reservierte IPs, keine Redirects
 * - V14.2.1: Überträgt das Gotify App-Token im Header `X-Gotify-Key` statt als Query-Parameter in der URL
 */
final readonly class GotifyNotificationAdapter implements NotificationChannelInterface
{
    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'server_url',
        'app_token',
        'priority',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Gotify;
    }

    public function getLabel(): string
    {
        return 'Gotify';
    }

    public function getDescription(): string
    {
        return 'Sendet Push-Benachrichtigungen an einen eigenen HTTPS-Gotify-Server (Authentifizierung per X-Gotify-Key-Header).';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Gotify-Kanal angegeben.');
        }

        $rawServer = $config['server_url'] ?? null;
        if (!is_string($rawServer) || preg_match('/[\r\n\x00\s]/', $rawServer) === 1) {
            throw new InvalidArgumentException('Gotify-Server-URL fehlt oder enthält unzulässige Zeichen.');
        }

        $serverUrl = rtrim(trim($rawServer), '/');
        $parts = parse_url($serverUrl);
        if (
            $serverUrl === ''
            || !is_array($parts)
            || strtolower($parts['scheme'] ?? '') !== 'https'
            || !isset($parts['host'])
            || trim($parts['host']) === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
        ) {
            throw new InvalidArgumentException('Die Gotify-Server-URL muss eine reine HTTPS-Basis-URL ohne Zugangsdaten oder Query sein.');
        }

        $rawToken = $config['app_token'] ?? null;
        if (!is_string($rawToken) || preg_match('/[\r\n\x00\s]/', $rawToken) === 1) {
            throw new InvalidArgumentException('Gotify App-Token fehlt oder enthält unzulässige Zeichen.');
        }

        $appToken = trim($rawToken);
        if (preg_match('/^[A-Za-z0-9._-]{8,256}$/', $appToken) !== 1) {
            throw new InvalidArgumentException('Gotify App-Token muss 8–256 gültige Zeichen (a-z, A-Z, 0-9, ., _, -) enthalten.');
        }

        $normalized = [
            'server_url' => $serverUrl,
            'app_token' => $appToken,
        ];

        if (array_key_exists('priority', $config) && $config['priority'] !== null && $config['priority'] !== '') {
            $prio = $this->parseInt($config['priority']);
            if ($prio === null || $prio < 0 || $prio > 10) {
                throw new InvalidArgumentException('Gotify-Priorität muss zwischen 0 und 10 liegen.');
            }
            $normalized['priority'] = $prio;
        }

        return $normalized;
    }

    public function send(array $decryptedConfig, NotificationMessage $message): void
    {
        try {
            $config = $this->validateConfig($decryptedConfig);
        } catch (InvalidArgumentException $exception) {
            throw new NotificationDeliveryException($exception->getMessage(), $exception);
        }

        $serverUrl = is_string($config['server_url']) ? $config['server_url'] : '';
        $appToken = is_string($config['app_token']) ? $config['app_token'] : '';

        $priority = isset($config['priority']) && is_int($config['priority'])
            ? $config['priority']
            : match ($message->eventType) {
                NotificationEventType::Down => 8,
                NotificationEventType::Reminder => 7,
                NotificationEventType::Warning => 6,
                NotificationEventType::Test => 5,
                NotificationEventType::Up => 4,
                NotificationEventType::Digest => 3,
            };

        $body = NotificationStatusStyle::sanitizeMultiline($message->body);
        if (NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)) {
            $body .= "\n\nDetails: " . trim((string) $message->deviceUrl);
        }

        /** @var array<string, mixed> $extras */
        $extras = [
            'client::display' => [
                'contentType' => 'text/plain',
            ],
        ];
        if (NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)) {
            $extras['client::notification'] = [
                'click' => [
                    'url' => trim((string) $message->deviceUrl),
                ],
            ];
        }

        $payload = [
            'title' => mb_substr(NotificationStatusStyle::sanitizeSingleLine($message->title), 0, 250, 'UTF-8'),
            'message' => mb_substr($body, 0, 8192, 'UTF-8'),
            'priority' => $priority,
            'extras' => $extras,
        ];

        $endpointUrl = $serverUrl . '/message';

        try {
            $response = $this->httpClient->postJson(
                url: $endpointUrl,
                payload: $payload,
                headers: [
                    'X-Gotify-Key' => $appToken,
                    'Accept' => 'application/json',
                ],
                allowedHosts: null,
            );
        } catch (SafeHttpException $exception) {
            $safeMessage = str_replace($appToken, '[REDACTED]', $exception->getMessage());

            throw new NotificationDeliveryException('Gotify-Zustellung fehlgeschlagen: ' . $safeMessage, $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Gotify-Server antwortete mit HTTP %d.', $response->statusCode));
        }
    }

    private function parseInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && preg_match('/^[0-9]+$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        return null;
    }
}
