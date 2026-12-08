<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 8 – Generischer HTTPS-JSON-Webhook über `SafeHttpClient` (T5.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.3: Deterministisches UTF-8-JSON-Encoding + optionale HMAC-SHA256-Payload-Signatur (`X-Heartbeat-Signature-256`)
 * - V1.3.6 / V12.3.1 / V15.3.2: Ausschließlich HTTPS, SSRF-Filter gegen private/reservierte IPs, keine Redirects
 * - V14.2.1: Optionale Authentifizierung per `Authorization: Bearer` oder Custom-Header (blockiert Smuggling-Header)
 */
final readonly class WebhookNotificationAdapter implements NotificationChannelInterface
{
    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'url',
        'bearer_token',
        'signing_secret',
        'custom_header_name',
        'custom_header_value',
    ];

    /**
     * HTTP-Header, die aus Sicherheitsgründen nicht über Custom-Header überschrieben werden dürfen.
     *
     * @var list<string>
     */
    private const array FORBIDDEN_CUSTOM_HEADERS = [
        'host',
        'content-type',
        'content-length',
        'transfer-encoding',
        'connection',
        'cookie',
        'x-heartbeat-event',
        'x-heartbeat-signature-256',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Webhook;
    }

    public function getLabel(): string
    {
        return 'Generischer Webhook (HTTPS JSON)';
    }

    public function getDescription(): string
    {
        return 'Sendet strukturierte JSON-Ereignisse per HTTPS POST an einen eigenen Webhook (optional mit Bearer-Token, Custom-Header oder HMAC-SHA256-Signatur).';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Webhook-Kanal angegeben.');
        }

        $rawUrl = $config['url'] ?? null;
        if (!is_string($rawUrl) || preg_match('/[\r\n\x00\s]/', $rawUrl) === 1) {
            throw new InvalidArgumentException('Webhook-URL fehlt oder enthält unzulässige Zeichen.');
        }

        $url = trim($rawUrl);
        if ($url === '' || strlen($url) > 2048 || !NotificationStatusStyle::isSafeHttpsUrl($url)) {
            throw new InvalidArgumentException('Die Webhook-URL muss eine gültige HTTPS-URL ohne eingebettete Zugangsdaten sein.');
        }

        $normalized = [
            'url' => $url,
        ];

        $hasBearer = false;
        if (array_key_exists('bearer_token', $config) && $config['bearer_token'] !== null && $config['bearer_token'] !== '') {
            if (!is_string($config['bearer_token']) || preg_match('/[\r\n\x00]/', $config['bearer_token']) === 1) {
                throw new InvalidArgumentException('Webhook Bearer-Token enthält unzulässige Zeichen.');
            }
            $bearer = trim($config['bearer_token']);
            if ($bearer === '' || strlen($bearer) > 512) {
                throw new InvalidArgumentException('Webhook Bearer-Token muss zwischen 1 und 512 Zeichen lang sein.');
            }
            $normalized['bearer_token'] = $bearer;
            $hasBearer = true;
        }

        if (array_key_exists('signing_secret', $config) && $config['signing_secret'] !== null && $config['signing_secret'] !== '') {
            if (!is_string($config['signing_secret']) || str_contains($config['signing_secret'], "\0")) {
                throw new InvalidArgumentException('Webhook Signing-Secret ist ungültig.');
            }
            $secret = $config['signing_secret'];
            if (strlen($secret) < 16 || strlen($secret) > 256) {
                throw new InvalidArgumentException('Webhook Signing-Secret muss zwischen 16 und 256 Zeichen lang sein.');
            }
            $normalized['signing_secret'] = $secret;
        }

        $rawHeaderName = $config['custom_header_name'] ?? null;
        $rawHeaderValue = $config['custom_header_value'] ?? null;
        $hasHeaderName = is_string($rawHeaderName) && trim($rawHeaderName) !== '';
        $hasHeaderValue = is_string($rawHeaderValue) && trim($rawHeaderValue) !== '';

        if ($hasHeaderName || $hasHeaderValue) {
            if (!$hasHeaderName || !$hasHeaderValue) {
                throw new InvalidArgumentException('Für einen benutzerdefinierten Header müssen Name und Wert gemeinsam angegeben werden.');
            }
            if (preg_match('/[\r\n\x00]/', $rawHeaderName) === 1 || preg_match('/[\r\n\x00]/', $rawHeaderValue) === 1) {
                throw new InvalidArgumentException('Benutzerdefinierter HTTP-Header enthält unzulässige Steuerzeichen.');
            }

            $headerName = trim($rawHeaderName);
            $headerValue = trim($rawHeaderValue);
            if (preg_match('/^[A-Za-z0-9-]{1,64}$/', $headerName) !== 1) {
                throw new InvalidArgumentException('Ungültiger Name für benutzerdefinierten HTTP-Header.');
            }
            $lowerHeaderName = strtolower($headerName);
            if (in_array($lowerHeaderName, self::FORBIDDEN_CUSTOM_HEADERS, true)) {
                throw new InvalidArgumentException(sprintf('Der HTTP-Header "%s" darf nicht überschrieben werden.', $headerName));
            }
            if ($hasBearer && $lowerHeaderName === 'authorization') {
                throw new InvalidArgumentException('Authorization-Header kann nicht zusätzlich zum Bearer-Token angegeben werden.');
            }
            if (strlen($headerValue) > 512) {
                throw new InvalidArgumentException('Wert des benutzerdefinierten HTTP-Headers darf maximal 512 Zeichen lang sein.');
            }

            $normalized['custom_header_name'] = $headerName;
            $normalized['custom_header_value'] = $headerValue;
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

        $url = is_string($config['url']) ? $config['url'] : '';
        $style = NotificationStatusStyle::forEventType($message->eventType);

        $deviceData = null;
        if ($message->device !== null) {
            $deviceData = [
                'id' => $message->device->getId(),
                'name' => $message->device->getName(),
                'slug' => $message->device->getSlug(),
                'placement' => $message->device->getPlacement(),
                'location' => $message->device->getLocation()->getName(),
                'status' => $message->device->getStatus()->value,
                'url' => NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl) ? trim((string) $message->deviceUrl) : null,
            ];
        }

        $payload = [
            'schema_version' => 1,
            'event' => $message->eventType->value,
            'severity' => $style->severity,
            'color' => $style->hexColor,
            'title' => NotificationStatusStyle::sanitizeSingleLine($message->title),
            'body' => NotificationStatusStyle::sanitizeMultiline($message->body),
            'occurred_at' => $message->occurredAt->format('Y-m-d\TH:i:s\Z'),
            'device' => $deviceData,
            'context' => $message->context,
        ];

        $jsonBody = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($jsonBody === false) {
            throw new NotificationDeliveryException('Webhook-JSON-Payload konnte nicht serialisiert werden.');
        }

        $headers = [
            'Content-Type' => 'application/json; charset=UTF-8',
            'Accept' => 'application/json',
            'X-Heartbeat-Event' => $message->eventType->value,
        ];

        if (isset($config['bearer_token']) && is_string($config['bearer_token'])) {
            $headers['Authorization'] = 'Bearer ' . $config['bearer_token'];
        }
        if (isset($config['custom_header_name'], $config['custom_header_value'])
            && is_string($config['custom_header_name'])
            && is_string($config['custom_header_value'])
        ) {
            $headers[$config['custom_header_name']] = $config['custom_header_value'];
        }
        if (isset($config['signing_secret']) && is_string($config['signing_secret'])) {
            $signature = hash_hmac('sha256', $jsonBody, $config['signing_secret']);
            $headers['X-Heartbeat-Signature-256'] = 'sha256=' . $signature;
        }

        try {
            $response = $this->httpClient->request(
                method: 'POST',
                url: $url,
                headers: $headers,
                body: $jsonBody,
                allowedHosts: null,
            );
        } catch (SafeHttpException $exception) {
            $secretsToRedact = [$url];
            if (isset($config['bearer_token']) && is_string($config['bearer_token'])) {
                $secretsToRedact[] = $config['bearer_token'];
            }
            if (isset($config['signing_secret']) && is_string($config['signing_secret'])) {
                $secretsToRedact[] = $config['signing_secret'];
            }
            if (isset($config['custom_header_value']) && is_string($config['custom_header_value'])) {
                $secretsToRedact[] = $config['custom_header_value'];
            }
            $safeMessage = str_replace($secretsToRedact, '[REDACTED]', $exception->getMessage());

            throw new NotificationDeliveryException('Webhook-Zustellung fehlgeschlagen: ' . $safeMessage, $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Webhook-Ziel antwortete mit HTTP %d.', $response->statusCode));
        }
    }
}
