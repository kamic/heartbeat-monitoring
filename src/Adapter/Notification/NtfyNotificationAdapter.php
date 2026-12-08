<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationEventType;
use App\Infrastructure\Http\SafeHttpClientInterface;
use App\Infrastructure\Http\SafeHttpException;
use InvalidArgumentException;

/**
 * Benachrichtigungs-Adapter 3 – ntfy (Cloud `https://ntfy.sh` & Self-Hosted über `SafeHttpClient`, T5.2).
 *
 * Verwendet den offiziellen UTF-8-JSON-Publish-Endpunkt (`POST https://<server>/`), wodurch Umlaute
 * nativ übertragen werden und keinerlei HTTP-Header-Injection über Betreffzeilen möglich ist (ASVS V1.3.11).
 * SSRF-, HTTPS-, Zertifikats- und Redirect-Schutz erfolgen zentral über `SafeHttpClient` (`V1.3.6`, `V12.3.1`, `V12.3.2`).
 */
final readonly class NtfyNotificationAdapter implements NotificationChannelInterface
{
    public const string DEFAULT_SERVER_URL = 'https://ntfy.sh';

    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = [
        'server_url',
        'topic',
        'access_token',
        'username',
        'password',
        'priority',
    ];

    public function __construct(
        private SafeHttpClientInterface $httpClient,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Ntfy;
    }

    public function getLabel(): string
    {
        return 'ntfy (Cloud & Self-Hosted)';
    }

    public function getDescription(): string
    {
        return 'Sendet Push-Benachrichtigungen an ntfy.sh oder einen eigenen HTTPS-ntfy-Server (Bearer-Token oder Basic-Auth).';
    }

    public function isFallbackCapable(): bool
    {
        return false;
    }

    public function validateConfig(array $config): array
    {
        $unknown = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für ntfy-Kanal angegeben.');
        }

        $rawServer = $config['server_url'] ?? self::DEFAULT_SERVER_URL;
        if (!is_string($rawServer) || preg_match('/[\r\n\x00\s]/', $rawServer) === 1) {
            throw new InvalidArgumentException('Ungültige ntfy-Server-URL.');
        }

        $serverUrl = rtrim(trim($rawServer), '/');
        if ($serverUrl === '') {
            $serverUrl = self::DEFAULT_SERVER_URL;
        }

        $parts = parse_url($serverUrl);
        if (
            !is_array($parts)
            || strtolower($parts['scheme'] ?? '') !== 'https'
            || !isset($parts['host'])
            || trim($parts['host']) === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
        ) {
            throw new InvalidArgumentException('Die ntfy-Server-URL muss eine reine HTTPS-Basis-URL ohne Zugangsdaten oder Query sein (z. B. https://ntfy.sh).');
        }

        $rawTopic = $config['topic'] ?? null;
        if (!is_string($rawTopic) || preg_match('/[\r\n\x00]/', $rawTopic) === 1) {
            throw new InvalidArgumentException('Bitte ein gültiges ntfy-Topic angeben.');
        }
        $topic = trim($rawTopic);
        if (preg_match('/^[A-Za-z0-9._-]{1,64}$/', $topic) !== 1) {
            throw new InvalidArgumentException('Das ntfy-Topic darf 1–64 Zeichen (a-z, A-Z, 0-9, ., _, -) enthalten.');
        }

        $normalized = [
            'server_url' => $serverUrl,
            'topic' => $topic,
        ];

        $hasToken = false;
        if (array_key_exists('access_token', $config) && $config['access_token'] !== null && $config['access_token'] !== '') {
            if (!is_string($config['access_token']) || preg_match('/[\r\n\x00]/', $config['access_token']) === 1) {
                throw new InvalidArgumentException('Ungültiges ntfy-Access-Token.');
            }
            $token = trim($config['access_token']);
            if (strlen($token) > 256) {
                throw new InvalidArgumentException('Das ntfy-Access-Token darf maximal 256 Zeichen lang sein.');
            }
            $normalized['access_token'] = $token;
            $hasToken = true;
        }

        $rawUser = $config['username'] ?? null;
        $rawPass = $config['password'] ?? null;
        $hasUser = is_string($rawUser) && trim($rawUser) !== '';
        $hasPass = is_string($rawPass) && $rawPass !== '';

        if ($hasUser || $hasPass) {
            if ($hasToken) {
                throw new InvalidArgumentException('Für ntfy bitte entweder Access-Token ODER Benutzername/Passwort konfigurieren.');
            }
            if (!$hasUser || !$hasPass) {
                throw new InvalidArgumentException('Für ntfy Basic-Auth müssen Benutzername und Passwort gemeinsam angegeben werden.');
            }
            if (preg_match('/[\r\n\x00:]/', $rawUser) === 1 || preg_match('/[\r\n\x00]/', $rawPass) === 1) {
                throw new InvalidArgumentException('ntfy-Zugangsdaten enthalten unzulässige Zeichen.');
            }
            $normalized['username'] = trim($rawUser);
            $normalized['password'] = $rawPass;
        }

        if (array_key_exists('priority', $config) && $config['priority'] !== null && $config['priority'] !== '') {
            $prio = $this->parseInt($config['priority']);
            if ($prio === null || $prio < 1 || $prio > 5) {
                throw new InvalidArgumentException('ntfy-Priorität muss zwischen 1 und 5 liegen.');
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

        $serverUrl = is_string($config['server_url']) ? $config['server_url'] : self::DEFAULT_SERVER_URL;
        $topic = is_string($config['topic']) ? $config['topic'] : '';
        $endpointUrl = $serverUrl . '/';

        $priority = isset($config['priority']) && is_int($config['priority'])
            ? $config['priority']
            : match ($message->eventType) {
                NotificationEventType::Down => 5,
                NotificationEventType::Warning, NotificationEventType::Reminder => 4,
                default => 3,
            };

        $tags = match ($message->eventType) {
            NotificationEventType::Down => ['rotating_light'],
            NotificationEventType::Warning => ['warning'],
            NotificationEventType::Reminder => ['bell'],
            NotificationEventType::Up => ['white_check_mark'],
            NotificationEventType::Digest => ['bar_chart'],
            NotificationEventType::Test => ['test_tube'],
        };

        $payload = [
            'topic' => $topic,
            'title' => mb_substr($this->sanitizeSingleLine($message->title), 0, 250, 'UTF-8'),
            'message' => mb_substr(str_replace("\0", '', $message->body), 0, 4096, 'UTF-8'),
            'priority' => $priority,
            'tags' => $tags,
        ];

        if ($message->deviceUrl !== null && trim($message->deviceUrl) !== '') {
            $payload['click'] = trim($message->deviceUrl);
        }

        $headers = [];
        if (isset($config['access_token']) && is_string($config['access_token'])) {
            $headers['Authorization'] = 'Bearer ' . $config['access_token'];
        } elseif (isset($config['username'], $config['password']) && is_string($config['username']) && is_string($config['password'])) {
            $headers['Authorization'] = 'Basic ' . base64_encode($config['username'] . ':' . $config['password']);
        }

        // Für Cloud-Instanz harte Host-Allowlist; Self-Hosted wird durch SafeHttpClient-SSRF-Filter geschützt
        $parsedHost = strtolower((string) (parse_url($serverUrl, PHP_URL_HOST) ?? ''));
        $allowedHosts = $parsedHost === 'ntfy.sh' ? ['ntfy.sh'] : null;

        try {
            $response = $this->httpClient->postJson(
                url: $endpointUrl,
                payload: $payload,
                headers: $headers,
                allowedHosts: $allowedHosts,
            );
        } catch (SafeHttpException $exception) {
            throw new NotificationDeliveryException('ntfy-Zustellung fehlgeschlagen: ' . $exception->getMessage(), $exception);
        }

        if (!$response->isSuccessful()) {
            throw new NotificationDeliveryException(sprintf('ntfy-Server antwortete mit HTTP %d.', $response->statusCode));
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

    private function sanitizeSingleLine(string $value): string
    {
        $cleaned = preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? trim($cleaned) : '';
    }
}
