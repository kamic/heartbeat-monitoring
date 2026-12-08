<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 4 – Telegram Bot API über `SafeHttpClient` mit harter Host-Allowlist (T5.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.3: Sicheres UTF-8-JSON-Encoding über `SafeHttpClient::postJson()` im Plaintext-Modus (keine Markdown/HTML-Injection)
 * - V1.3.6 / V13.2.4: Ausschließlich HTTPS gegen `api.telegram.org` (SSRF-Schutz, keine Redirects)
 * - V12.3.1 / V15.3.2: TLS >= 1.2 + Zertifikatsprüfung + striktes Redirect-Verbot via `SafeHttpClient`
 */
final readonly class TelegramNotificationAdapter implements NotificationChannelInterface
{
    public const string API_BASE_URL = 'https://api.telegram.org';

    /** @var list<string> */
    public const array ALLOWED_HOSTS = ['api.telegram.org'];

    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'bot_token',
        'chat_id',
        'message_thread_id',
        'disable_notification',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Telegram;
    }

    public function getLabel(): string
    {
        return 'Telegram';
    }

    public function getDescription(): string
    {
        return 'Sendet Benachrichtigungen über die offizielle Telegram Bot API (api.telegram.org) an einen Chat, eine Gruppe oder ein Forum-Topic.';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Telegram-Kanal angegeben.');
        }

        $rawToken = $config['bot_token'] ?? null;
        if (!is_string($rawToken) || preg_match('/[\r\n\x00\s]/', $rawToken) === 1) {
            throw new InvalidArgumentException('Telegram Bot-Token fehlt oder enthält unzulässige Zeichen.');
        }
        $botToken = trim($rawToken);
        if (preg_match('/^[0-9]{5,20}:[A-Za-z0-9_-]{20,128}$/', $botToken) !== 1) {
            throw new InvalidArgumentException('Ungültiges Telegram Bot-Token-Format (erwartet: <Ziffern>:<Token>).');
        }

        $rawChatId = $config['chat_id'] ?? null;
        $chatId = $this->normalizeChatId($rawChatId);

        $normalized = [
            'bot_token' => $botToken,
            'chat_id' => $chatId,
        ];

        if (array_key_exists('message_thread_id', $config) && $config['message_thread_id'] !== null && $config['message_thread_id'] !== '') {
            $threadId = $this->parsePositiveInt($config['message_thread_id']);
            if ($threadId === null || $threadId > 2_147_483_647) {
                throw new InvalidArgumentException('Telegram Message-Thread-ID muss eine positive Ganzzahl sein.');
            }
            $normalized['message_thread_id'] = $threadId;
        }

        if (array_key_exists('disable_notification', $config) && $config['disable_notification'] !== null && $config['disable_notification'] !== '') {
            $disable = $this->parseBool($config['disable_notification']);
            if ($disable === null) {
                throw new InvalidArgumentException('Ungültiger Wert für disable_notification.');
            }
            $normalized['disable_notification'] = $disable;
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

        $botToken = is_string($config['bot_token']) ? $config['bot_token'] : '';
        $chatId = is_string($config['chat_id']) ? $config['chat_id'] : '';

        $title = NotificationStatusStyle::sanitizeSingleLine($message->title);
        $body = NotificationStatusStyle::sanitizeMultiline($message->body);
        $textParts = [$title];
        if (trim($body) !== '') {
            $textParts[] = $body;
        }
        if (NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)) {
            $textParts[] = 'Details: ' . trim((string) $message->deviceUrl);
        }

        $text = mb_substr(implode("\n\n", $textParts), 0, 4096, 'UTF-8');

        $payload = [
            'chat_id' => $chatId,
            'text' => $text,
            'link_preview_options' => ['is_disabled' => true],
        ];

        if (isset($config['message_thread_id']) && is_int($config['message_thread_id'])) {
            $payload['message_thread_id'] = $config['message_thread_id'];
        }
        if (isset($config['disable_notification']) && is_bool($config['disable_notification'])) {
            $payload['disable_notification'] = $config['disable_notification'];
        }

        $endpointUrl = self::API_BASE_URL . '/bot' . $botToken . '/sendMessage';

        try {
            $response = $this->httpClient->postJson(
                url: $endpointUrl,
                payload: $payload,
                headers: ['Accept' => 'application/json'],
                allowedHosts: self::ALLOWED_HOSTS,
            );
        } catch (SafeHttpException $exception) {
            // Niemals den Pfad oder das Bot-Token in Fehlermeldungen leaken
            $safeMessage = str_replace($botToken, '[REDACTED]', $exception->getMessage());

            throw new NotificationDeliveryException('Telegram-Zustellung fehlgeschlagen: ' . $safeMessage, $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Telegram-API antwortete mit HTTP %d.', $response->statusCode));
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body, true);
        if (!is_array($decoded) || ($decoded['ok'] ?? null) !== true) {
            throw new NotificationDeliveryException('Telegram-API meldete einen Zustellfehler.');
        }
    }

    private function normalizeChatId(mixed $raw): string
    {
        if (is_int($raw)) {
            return (string) $raw;
        }
        if (!is_string($raw) || preg_match('/[\r\n\x00]/', $raw) === 1) {
            throw new InvalidArgumentException('Telegram Chat-ID fehlt oder enthält unzulässige Zeichen.');
        }

        $trimmed = trim($raw);
        if (
            preg_match('/^-?[0-9]{1,32}$/', $trimmed) !== 1
            && preg_match('/^@[A-Za-z0-9_]{5,32}$/', $trimmed) !== 1
        ) {
            throw new InvalidArgumentException('Ungültige Telegram Chat-ID (erlaubt: numerische ID oder @Kanalname).');
        }

        return $trimmed;
    }

    private function parsePositiveInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value > 0 ? $value : null;
        }
        if (is_string($value) && preg_match('/^[1-9][0-9]*$/', trim($value)) === 1) {
            return (int) trim($value);
        }

        return null;
    }

    private function parseBool(mixed $value): ?bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if ($value === 1 || $value === '1' || $value === 'true') {
            return true;
        }
        if ($value === 0 || $value === '0' || $value === 'false') {
            return false;
        }

        return null;
    }
}
