<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 7 – Slack Incoming Webhook mit nativem Block Kit & Status-Farbkodierung (T5.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.3: Sicheres UTF-8-JSON-Encoding + `mrkdwn`-Escaping (`&`, `<`, `>`) gegen Slack-Mention-/Link-Injection
 * - V1.3.6 / V13.2.4: Ausschließlich HTTPS gegen `hooks.slack.com` mit strenger Pfad-Validierung
 * - V12.3.1 / V15.3.2: TLS >= 1.2 + Zertifikatsprüfung + Redirect-Verbot via `SafeHttpClient`
 */
final readonly class SlackNotificationAdapter implements NotificationChannelInterface
{
    /** @var list<string> */
    public const array ALLOWED_HOSTS = ['hooks.slack.com'];

    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'webhook_url',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Slack;
    }

    public function getLabel(): string
    {
        return 'Slack (Incoming Webhook)';
    }

    public function getDescription(): string
    {
        return 'Sendet farblich kodierte native Slack-Block-Kit-Nachrichten über einen Incoming Webhook (hooks.slack.com).';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für Slack-Kanal angegeben.');
        }

        $rawUrl = $config['webhook_url'] ?? null;
        if (!is_string($rawUrl) || preg_match('/[\r\n\x00\s]/', $rawUrl) === 1) {
            throw new InvalidArgumentException('Slack-Webhook-URL fehlt oder enthält unzulässige Zeichen.');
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
            || preg_match('#^/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]{16,128}$#', $parts['path']) !== 1
        ) {
            throw new InvalidArgumentException('Ungültige Slack-Webhook-URL (erwartet: https://hooks.slack.com/services/<T>/<B>/<Token>).');
        }

        return [
            'webhook_url' => $webhookUrl,
        ];
    }

    public function send(array $decryptedConfig, NotificationMessage $message): void
    {
        try {
            $config = $this->validateConfig($decryptedConfig);
        } catch (InvalidArgumentException $exception) {
            throw new NotificationDeliveryException($exception->getMessage(), $exception);
        }

        $webhookUrl = is_string($config['webhook_url']) ? $config['webhook_url'] : '';
        $style = NotificationStatusStyle::forEventType($message->eventType);

        $title = NotificationStatusStyle::sanitizeSingleLine($message->title);
        $body = NotificationStatusStyle::sanitizeMultiline($message->body);

        /** @var list<array<string, mixed>> $blocks */
        $blocks = [
            [
                'type' => 'header',
                'text' => [
                    'type' => 'plain_text',
                    'text' => mb_substr($title, 0, 150, 'UTF-8'),
                    'emoji' => false,
                ],
            ],
        ];

        $metaFields = $this->buildMetaFields($message, $style);
        if ($metaFields !== []) {
            $blocks[] = [
                'type' => 'section',
                'fields' => $metaFields,
            ];
        }

        if (trim($body) !== '') {
            $blocks[] = [
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => mb_substr($this->escapeMrkdwn($body), 0, 3000, 'UTF-8'),
                ],
            ];
        }

        if (NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)) {
            $blocks[] = [
                'type' => 'actions',
                'elements' => [
                    [
                        'type' => 'button',
                        'text' => [
                            'type' => 'plain_text',
                            'text' => 'Gerät im Dashboard öffnen',
                            'emoji' => false,
                        ],
                        'url' => trim((string) $message->deviceUrl),
                    ],
                ],
            ];
        }

        $blocks[] = [
            'type' => 'context',
            'elements' => [
                [
                    'type' => 'plain_text',
                    'text' => sprintf(
                        'Heartbeat Monitoring • %s UTC',
                        $message->occurredAt->format('Y-m-d H:i:s'),
                    ),
                    'emoji' => false,
                ],
            ],
        ];

        $payload = [
            'text' => mb_substr($title, 0, 300, 'UTF-8'),
            'attachments' => [
                [
                    'color' => $style->hexColor,
                    'fallback' => mb_substr($title, 0, 300, 'UTF-8'),
                    'blocks' => $blocks,
                ],
            ],
        ];

        try {
            $response = $this->httpClient->postJson(
                url: $webhookUrl,
                payload: $payload,
                headers: ['Accept' => 'text/plain, application/json'],
                allowedHosts: self::ALLOWED_HOSTS,
            );
        } catch (SafeHttpException $exception) {
            $safeMessage = str_replace($webhookUrl, '[REDACTED]', $exception->getMessage());

            throw new NotificationDeliveryException('Slack-Zustellung fehlgeschlagen: ' . $safeMessage, $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('Slack-Webhook antwortete mit HTTP %d.', $response->statusCode));
        }

        $trimmedBody = strtolower(trim($response->body));
        if ($trimmedBody !== '' && $trimmedBody !== 'ok') {
            throw new NotificationDeliveryException('Slack-Webhook meldete einen Zustellfehler.');
        }
    }

    /**
     * @return list<array{type: string, text: string}>
     */
    private function buildMetaFields(NotificationMessage $message, NotificationStatusStyle $style): array
    {
        $fields = [
            [
                'type' => 'mrkdwn',
                'text' => "*Ereignis:*\n" . $this->escapeMrkdwn($style->label),
            ],
        ];

        $locationName = $message->device !== null
            ? $message->device->getLocation()->getName()
            : $this->contextString($message->context, 'location_name');
        if ($locationName !== null) {
            $fields[] = [
                'type' => 'mrkdwn',
                'text' => "*Standort:*\n" . $this->escapeMrkdwn(mb_substr($locationName, 0, 500, 'UTF-8')),
            ];
        }

        $deviceName = $message->device !== null
            ? $message->device->getName()
            : $this->contextString($message->context, 'device_name');
        if ($deviceName !== null) {
            $fields[] = [
                'type' => 'mrkdwn',
                'text' => "*Gerät:*\n" . $this->escapeMrkdwn(mb_substr($deviceName, 0, 500, 'UTF-8')),
            ];
        }

        $placement = $message->device !== null
            ? $message->device->getPlacement()
            : $this->contextString($message->context, 'placement');
        if ($placement !== null && trim($placement) !== '') {
            $fields[] = [
                'type' => 'mrkdwn',
                'text' => "*Aufstellort:*\n" . $this->escapeMrkdwn(mb_substr(NotificationStatusStyle::sanitizeSingleLine($placement), 0, 500, 'UTF-8')),
            ];
        }

        return $fields;
    }

    /**
     * Escapet Slack-mrkdwn-Steuerzeichen (`&`, `<`, `>`), um `<!channel>` / Link-Injection zu verhindern (ASVS V1.2.3).
     */
    private function escapeMrkdwn(string $text): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $text);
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
