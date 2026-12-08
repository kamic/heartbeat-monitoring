<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 2 – Pushover über `SafeHttpClient` mit harter Host-Allowlist (T5.2).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.6 / V13.2.4: Ausschließlich HTTPS gegen `api.pushover.net` (SSRF-Schutz, keine Redirects)
 * - V12.3.1 / V12.3.2: TLS >= 1.2 + strikte Zertifikatsprüfung via `SafeHttpClient`
 */
final readonly class PushoverNotificationAdapter implements NotificationChannelInterface
{
    public const string ENDPOINT_URL = 'https://api.pushover.net/1/messages.json';

    /** @var list<string> */
    public const array ALLOWED_HOSTS = ['api.pushover.net'];

    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'api_token',
        'user_key',
        'device',
        'priority',
        'sound',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Pushover;
    }

    public function getLabel(): string
    {
        return 'Pushover';
    }

    public function getDescription(): string
    {
        return 'Sendet Push-Benachrichtigungen über die Pushover-API (api.pushover.net) mit Prioritäten und optionaler Geräteauswahl.';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Pushover-Kanal angegeben.');
        }

        $apiToken = $this->requireToken($config['api_token'] ?? null, 'API-Token');
        $userKey = $this->requireToken($config['user_key'] ?? null, 'User-/Group-Key');

        $normalized = [
            'api_token' => $apiToken,
            'user_key' => $userKey,
        ];

        if (array_key_exists('device', $config) && $config['device'] !== null && $config['device'] !== '') {
            if (!is_string($config['device']) || preg_match('/^[A-Za-z0-9_-]{1,25}$/', trim($config['device'])) !== 1) {
                throw new InvalidArgumentException('Ungültiger Pushover-Gerätename (erlaubt: 1–25 Zeichen a-z, A-Z, 0-9, _, -).');
            }
            $normalized['device'] = trim($config['device']);
        }

        if (array_key_exists('priority', $config) && $config['priority'] !== null && $config['priority'] !== '') {
            $prio = $this->parseInt($config['priority']);
            if ($prio === null || $prio < -2 || $prio > 2) {
                throw new InvalidArgumentException('Pushover-Priorität muss zwischen -2 und 2 liegen.');
            }
            $normalized['priority'] = $prio;
        }

        if (array_key_exists('sound', $config) && $config['sound'] !== null && $config['sound'] !== '') {
            if (!is_string($config['sound']) || preg_match('/^[a-z0-9_-]{1,32}$/', strtolower(trim($config['sound']))) !== 1) {
                throw new InvalidArgumentException('Ungültiger Pushover-Sound-Name.');
            }
            $normalized['sound'] = strtolower(trim($config['sound']));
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

        $priority = isset($config['priority']) && is_int($config['priority'])
            ? $config['priority']
            : ($message->eventType === NotificationEventType::Down ? 1 : 0);

        $fields = [
            'token' => is_string($config['api_token']) ? $config['api_token'] : '',
            'user' => is_string($config['user_key']) ? $config['user_key'] : '',
            'title' => mb_substr($this->sanitizeSingleLine($message->title), 0, 250, 'UTF-8'),
            'message' => mb_substr(str_replace("\0", '', $message->body), 0, 1024, 'UTF-8'),
            'priority' => (string) $priority,
            'timestamp' => (string) $message->occurredAt->getTimestamp(),
        ];

        // Pushover Emergency-Priorität (2) verlangt zwingend `retry` (>= 30s) und `expire` (<= 10800s)
        if ($priority === 2) {
            $fields['retry'] = '60';
            $fields['expire'] = '3600';
        }

        if (isset($config['device']) && is_string($config['device'])) {
            $fields['device'] = $config['device'];
        }
        if (isset($config['sound']) && is_string($config['sound'])) {
            $fields['sound'] = $config['sound'];
        }
        if ($message->deviceUrl !== null && trim($message->deviceUrl) !== '') {
            $fields['url'] = mb_substr(trim($message->deviceUrl), 0, 512, 'UTF-8');
        }

        try {
            $response = $this->httpClient->postForm(
                url: self::ENDPOINT_URL,
                fields: $fields,
                headers: [],
                allowedHosts: self::ALLOWED_HOSTS,
            );
        } catch (SafeHttpException $exception) {
            throw new NotificationDeliveryException('Pushover-Zustellung fehlgeschlagen: ' . $exception->getMessage(), $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Pushover-API antwortete mit HTTP %d.', $response->statusCode));
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body, true);
        if (!is_array($decoded) || ($decoded['status'] ?? null) !== 1) {
            throw new NotificationDeliveryException('Pushover-API meldete einen Zustellfehler.');
        }
    }

    private function requireToken(mixed $raw, string $fieldLabel): string
    {
        if (!is_string($raw) || preg_match('/[\r\n\x00]/', $raw) === 1) {
            throw new InvalidArgumentException(sprintf('Pushover %s fehlt oder ist ungültig.', $fieldLabel));
        }

        $trimmed = trim($raw);
        if (preg_match('/^[A-Za-z0-9]{20,64}$/', $trimmed) !== 1) {
            throw new InvalidArgumentException(sprintf('Pushover %s muss 20–64 alphanumerische Zeichen enthalten.', $fieldLabel));
        }

        return $trimmed;
    }

    private function parseInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && preg_match('/^-?[0-9]+$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        return null;
    }

    private function sanitizeSingleLine(string $value): string
    {
        $cleaned = preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? trim($cleaned) : '';
    }
}
