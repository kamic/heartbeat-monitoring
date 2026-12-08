<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 6 – Discord Webhook mit nativen Embeds & Status-Farbkodierung (T5.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.3: Sicheres UTF-8-JSON-Encoding über `SafeHttpClient::postJson()` + `allowed_mentions.parse=[]` gegen Mention-Injection
 * - V1.3.6 / V13.2.4: Ausschließlich HTTPS gegen `discord.com` / `discordapp.com` mit strenger Pfad-Validierung
 * - V12.3.1 / V15.3.2: TLS >= 1.2 + Zertifikatsprüfung + Redirect-Verbot via `SafeHttpClient`
 */
final readonly class DiscordNotificationAdapter implements NotificationChannelInterface
{
    /** @var list<string> */
    public const array ALLOWED_HOSTS = ['discord.com', 'discordapp.com'];

    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'webhook_url',
        'username',
        'thread_id',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Discord;
    }

    public function getLabel(): string
    {
        return 'Discord (Webhook)';
    }

    public function getDescription(): string
    {
        return 'Sendet farblich kodierte native Discord-Embeds über einen Discord-Kanal-Webhook (discord.com).';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Discord-Kanal angegeben.');
        }

        $rawUrl = $config['webhook_url'] ?? null;
        if (!is_string($rawUrl) || preg_match('/[\r\n\x00\s]/', $rawUrl) === 1) {
            throw new InvalidArgumentException('Discord-Webhook-URL fehlt oder enthält unzulässige Zeichen.');
        }

        $webhookUrl = trim($rawUrl);
        $parts = parse_url($webhookUrl);
        if (
            !is_array($parts)
            || strtolower($parts['scheme'] ?? '') !== 'https'
            || !isset($parts['host'])
            || !in_array(strtolower($parts['host']), self::ALLOWED_HOSTS, true)
            || isset($parts['port'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || !isset($parts['path'])
            || preg_match('#^/api/webhooks/[0-9]{15,25}/[A-Za-z0-9._-]{30,128}$#', $parts['path']) !== 1
        ) {
            throw new InvalidArgumentException('Ungültige Discord-Webhook-URL (erwartet: https://discord.com/api/webhooks/<ID>/<Token>).');
        }

        $normalized = [
            'webhook_url' => $webhookUrl,
        ];

        if (array_key_exists('username', $config) && $config['username'] !== null && $config['username'] !== '') {
            if (!is_string($config['username']) || preg_match('/[\r\n\x00]/', $config['username']) === 1) {
                throw new InvalidArgumentException('Ungültiger Discord-Benutzername.');
            }
            $username = NotificationStatusStyle::sanitizeSingleLine($config['username']);
            if ($username === '' || mb_strlen($username, 'UTF-8') > 80) {
                throw new InvalidArgumentException('Discord-Benutzername muss zwischen 1 und 80 Zeichen lang sein.');
            }
            $normalized['username'] = $username;
        }

        if (array_key_exists('thread_id', $config) && $config['thread_id'] !== null && $config['thread_id'] !== '') {
            if (!is_string($config['thread_id']) && !is_int($config['thread_id'])) {
                throw new InvalidArgumentException('Ungültige Discord-Thread-ID.');
            }
            $threadId = trim((string) $config['thread_id']);
            if (preg_match('/^[0-9]{15,25}$/', $threadId) !== 1) {
                throw new InvalidArgumentException('Discord-Thread-ID muss eine 15–25-stellige Snowflake-ID sein.');
            }
            $normalized['thread_id'] = $threadId;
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

        $webhookUrl = is_string($config['webhook_url']) ? $config['webhook_url'] : '';
        $endpointUrl = $webhookUrl;
        if (isset($config['thread_id']) && is_string($config['thread_id'])) {
            $endpointUrl .= '?thread_id=' . $config['thread_id'];
        }

        $style = NotificationStatusStyle::forEventType($message->eventType);
        $fields = $this->buildEmbedFields($message, $style);

        $embed = [
            'title' => mb_substr(NotificationStatusStyle::sanitizeSingleLine($message->title), 0, 256, 'UTF-8'),
            'description' => mb_substr(NotificationStatusStyle::sanitizeMultiline($message->body), 0, 4096, 'UTF-8'),
            'color' => $style->decimalColor,
            'timestamp' => $message->occurredAt->format('Y-m-d\TH:i:s\Z'),
            'fields' => $fields,
            'footer' => [
                'text' => 'Heartbeat Monitoring',
            ],
        ];

        if (NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)) {
            $embed['url'] = trim((string) $message->deviceUrl);
        }

        $payload = [
            'username' => isset($config['username']) && is_string($config['username'])
                ? $config['username']
                : 'Heartbeat Monitoring',
            // Verhindert @everyone / @here / Rollen-Mentions durch fremde Ping-Texte
            'allowed_mentions' => [
                'parse' => [],
            ],
            'embeds' => [$embed],
        ];

        try {
            $response = $this->httpClient->postJson(
                url: $endpointUrl,
                payload: $payload,
                headers: ['Accept' => 'application/json'],
                allowedHosts: self::ALLOWED_HOSTS,
            );
        } catch (SafeHttpException $exception) {
            $safeMessage = str_replace($webhookUrl, '[REDACTED]', $exception->getMessage());

            throw new NotificationDeliveryException('Discord-Zustellung fehlgeschlagen: ' . $safeMessage, $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Discord-Webhook antwortete mit HTTP %d.', $response->statusCode));
        }
    }

    /**
     * @return list<array{name: string, value: string, inline: bool}>
     */
    private function buildEmbedFields(NotificationMessage $message, NotificationStatusStyle $style): array
    {
        $fields = [
            [
                'name' => 'Ereignis',
                'value' => $style->label,
                'inline' => true,
            ],
        ];

        $locationName = $message->device !== null
            ? $message->device->getLocation()->getName()
            : $this->contextString($message->context, 'location_name');
        if ($locationName !== null) {
            $fields[] = [
                'name' => 'Standort',
                'value' => mb_substr($locationName, 0, 1024, 'UTF-8'),
                'inline' => true,
            ];
        }

        $deviceName = $message->device !== null
            ? $message->device->getName()
            : $this->contextString($message->context, 'device_name');
        if ($deviceName !== null) {
            $fields[] = [
                'name' => 'Gerät',
                'value' => mb_substr($deviceName, 0, 1024, 'UTF-8'),
                'inline' => true,
            ];
        }

        $placement = $message->device !== null
            ? $message->device->getPlacement()
            : $this->contextString($message->context, 'placement');
        if ($placement !== null && trim($placement) !== '') {
            $fields[] = [
                'name' => 'Aufstellort',
                'value' => mb_substr(NotificationStatusStyle::sanitizeSingleLine($placement), 0, 1024, 'UTF-8'),
                'inline' => true,
            ];
        }

        $reason = $this->contextString($message->context, 'reason');
        if ($reason !== null) {
            $fields[] = [
                'name' => 'Grund',
                'value' => mb_substr($reason, 0, 1024, 'UTF-8'),
                'inline' => false,
            ];
        }

        return $fields;
    }

    /**
     * @param array<string, scalar|null> $context
     */
    private function contextString(array $context, string $key): ?string
    {
        if (!array_key_exists($key, $context) || $context[$key] === null) {
            return null;
        }

        $value = NotificationStatusStyle::sanitizeSingleLine((string) $context[$key]);

        return $value !== '' ? $value : null;
    }
}
