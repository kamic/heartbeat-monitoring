<?php

declare(strict_types=1);

namespace App\Application\Service\Account;

use App\Adapter\Notification\NotificationChannelRegistry;
use App\Application\Service\Auth\PasskeyService;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\Notification\NotificationScope;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\User;
use App\Domain\Enum\NotificationChannelType;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Throwable;

/**
 * Stellt sämtliche View-Daten für die Konto-, 2FA-, Session- und Alarmkanal-Seite (`/account`, T6.5) zusammen.
 *
 * Sicherheitsgarantien:
 * - Secret-Maskierung: Niemals Klartext-Tokens, Passwörter, Bot-Tokens oder Webhook-URLs in HTML-Formularen!
 * - IDOR-/Scope-Filterung: Standorte und Geräte für den Kanal-Scope stammen strikt aus `LocationService`/`DeviceService::listForUser()`.
 */
final readonly class AccountPageViewBuilder
{
    /** @var list<string> */
    private const array COMMON_TIMEZONES = [
        'Europe/Vienna',
        'Europe/Berlin',
        'Europe/Zurich',
        'UTC',
        'Europe/London',
        'America/New_York',
    ];

    public function __construct(
        private AccountService $accountService,
        private PasskeyService $passkeyService,
        private NotificationChannelService $channelService,
        private NotificationChannelRegistry $channelRegistry,
        private LocationService $locationService,
        private DeviceService $deviceService,
        private SessionService $sessionService,
        private SettingsService $settingsService,
        private EntityManagerInterface $entityManager,
    ) {
    }

    /**
     * Baut den vollständigen Twig-Kontext für `templates/account/index.html.twig`.
     *
     * @param list<string> $formErrors
     * @param list<array{type: string, message: string}> $flashMessages
     * @param array<string, mixed> $channelDraft
     *
     * @return array<string, mixed>
     */
    public function build(
        User $user,
        \App\Domain\Entity\UserSession $session,
        string $csrfToken,
        array $formErrors = [],
        array $flashMessages = [],
        string $errorSection = '',
        array $channelDraft = [],
    ): array {
        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $displayTimezone = $this->settingsService->get(SettingsService::KEY_APP_TIMEZONE, 'Europe/Vienna') ?? 'Europe/Vienna';

        $locations = $this->locationService->listForUser($user);
        $devices = $this->deviceService->listForUser($user);

        /** @var array<int, string> $locationNameById */
        $locationNameById = [];
        foreach ($locations as $loc) {
            if ($loc->getId() !== null) {
                $locationNameById[$loc->getId()] = $loc->getName();
            }
        }

        /** @var array<int, string> $deviceNameById */
        $deviceNameById = [];
        foreach ($devices as $dev) {
            if ($dev->getId() !== null) {
                $deviceNameById[$dev->getId()] = $dev->getLocation()->getName() . ' / ' . $dev->getName();
            }
        }

        $channels = $this->channelService->listForUser($user);
        $channelViews = [];
        foreach ($channels as $channel) {
            $channelViews[] = $this->projectChannelMasked($channel, $locationNameById, $deviceNameById);
        }

        $adapters = [];
        foreach ($this->channelRegistry->getAll() as $adapter) {
            $adapters[] = [
                'type' => $adapter->getType()->value,
                'label' => $adapter->getLabel(),
                'description' => $adapter->getDescription(),
                'fallback_capable' => $adapter->isFallbackCapable(),
            ];
        }

        $passkeys = [];
        foreach ($this->passkeyService->listPasskeysForUser($user) as $pk) {
            $passkeys[] = [
                'id' => $pk->getId(),
                'label' => $pk->getLabel(),
                'created_at' => $pk->getCreatedAt(),
                'last_used_at' => $pk->getLastUsedAt(),
            ];
        }

        $recentLogs = $this->loadRecentLogsForChannels($channels);

        return [
            'app_name' => $appName,
            'display_timezone' => $displayTimezone,
            'current_user' => $user,
            'current_path' => '/account',
            'csrf_token' => $csrfToken,
            'is_recently_authenticated' => $this->sessionService->isRecentlyAuthenticated($session),
            'assigned_locations' => $locations,
            'accessible_devices' => $devices,
            'passkeys' => $passkeys,
            'active_sessions' => $this->accountService->listOwnActiveSessions($user, $session),
            'channels' => $channelViews,
            'channel_adapters' => $adapters,
            'channel_limit' => NotificationChannelService::MAX_CHANNELS_PER_USER,
            'recent_logs' => $recentLogs,
            'form_errors' => $formErrors,
            'error_section' => $errorSection,
            'flash_messages' => $flashMessages,
            'channel_draft' => $channelDraft,
            'common_timezones' => self::COMMON_TIMEZONES,
            'all_timezones' => DateTimeZone::listIdentifiers(),
            'placeholders' => [
                'ntfy_server_url' => 'https://ntfy.sh',
                'gotify_server_url' => 'https://gotify.example.org',
                'discord_webhook_url' => 'https://discord.com/api/webhooks/123456789012345678/...',
                'slack_webhook_url' => 'https://hooks.slack.com/services/T00000000/B00000000/...',
                'webhook_url' => 'https://hooks.example.org/heartbeat',
            ],
        ];
    }

    /**
     * Projiziert einen Alarmierungskanal mit strikt maskierten Secrets für UI und JSON-Antworten.
     *
     * @param array<int, string> $locationNameById
     * @param array<int, string> $deviceNameById
     *
     * @return array<string, mixed>
     */
    public function projectChannelMasked(
        NotificationChannel $channel,
        array $locationNameById = [],
        array $deviceNameById = [],
    ): array {
        $decrypted = [];
        try {
            $decrypted = $this->channelService->decryptConfig($channel);
        } catch (Throwable) {
            $decrypted = [];
        }

        $type = $channel->getType();
        $adapter = $this->channelRegistry->get($type);
        $scope = NotificationScope::fromJson($channel->getScopeJson());

        $safeConfig = [];
        $maskedSecrets = [];

        switch ($type) {
            case NotificationChannelType::Email:
                $safeConfig['to'] = $this->strOrEmpty($decrypted['to'] ?? null);
                $safeConfig['subject_prefix'] = $this->strOrEmpty($decrypted['subject_prefix'] ?? null);
                break;

            case NotificationChannelType::Pushover:
                $safeConfig['device'] = $this->strOrEmpty($decrypted['device'] ?? null);
                $safeConfig['priority'] = isset($decrypted['priority']) && is_int($decrypted['priority']) ? (string) $decrypted['priority'] : '';
                $safeConfig['sound'] = $this->strOrEmpty($decrypted['sound'] ?? null);
                $maskedSecrets['has_api_token'] = $this->hasNonEmptyString($decrypted['api_token'] ?? null);
                $maskedSecrets['has_user_key'] = $this->hasNonEmptyString($decrypted['user_key'] ?? null);
                break;

            case NotificationChannelType::Ntfy:
                $safeConfig['server_url'] = $this->strOrEmpty($decrypted['server_url'] ?? null);
                $safeConfig['topic'] = $this->strOrEmpty($decrypted['topic'] ?? null);
                $safeConfig['username'] = $this->strOrEmpty($decrypted['username'] ?? null);
                $safeConfig['priority'] = isset($decrypted['priority']) && is_int($decrypted['priority']) ? (string) $decrypted['priority'] : '';
                $maskedSecrets['has_access_token'] = $this->hasNonEmptyString($decrypted['access_token'] ?? null);
                $maskedSecrets['has_password'] = $this->hasNonEmptyString($decrypted['password'] ?? null);
                break;

            case NotificationChannelType::Telegram:
                $safeConfig['chat_id'] = $this->strOrEmpty($decrypted['chat_id'] ?? null);
                $safeConfig['message_thread_id'] = isset($decrypted['message_thread_id']) && is_int($decrypted['message_thread_id'])
                    ? (string) $decrypted['message_thread_id']
                    : '';
                $safeConfig['disable_notification'] = (bool) ($decrypted['disable_notification'] ?? false);
                $maskedSecrets['has_bot_token'] = $this->hasNonEmptyString($decrypted['bot_token'] ?? null);
                break;

            case NotificationChannelType::Gotify:
                $safeConfig['server_url'] = $this->strOrEmpty($decrypted['server_url'] ?? null);
                $safeConfig['priority'] = isset($decrypted['priority']) && is_int($decrypted['priority']) ? (string) $decrypted['priority'] : '';
                $maskedSecrets['has_app_token'] = $this->hasNonEmptyString($decrypted['app_token'] ?? null);
                break;

            case NotificationChannelType::Discord:
                $safeConfig['username'] = $this->strOrEmpty($decrypted['username'] ?? null);
                $safeConfig['thread_id'] = $this->strOrEmpty($decrypted['thread_id'] ?? null);
                $maskedSecrets['has_webhook_url'] = $this->hasNonEmptyString($decrypted['webhook_url'] ?? null);
                $maskedSecrets['host_hint'] = $this->extractSafeHostHint($decrypted['webhook_url'] ?? null);
                break;

            case NotificationChannelType::Slack:
                $maskedSecrets['has_webhook_url'] = $this->hasNonEmptyString($decrypted['webhook_url'] ?? null);
                $maskedSecrets['host_hint'] = $this->extractSafeHostHint($decrypted['webhook_url'] ?? null);
                break;

            case NotificationChannelType::Webhook:
                $safeConfig['custom_header_name'] = $this->strOrEmpty($decrypted['custom_header_name'] ?? null);
                $maskedSecrets['has_url'] = $this->hasNonEmptyString($decrypted['url'] ?? null);
                $maskedSecrets['host_hint'] = $this->extractSafeHostHint($decrypted['url'] ?? null);
                $maskedSecrets['has_bearer_token'] = $this->hasNonEmptyString($decrypted['bearer_token'] ?? null);
                $maskedSecrets['has_signing_secret'] = $this->hasNonEmptyString($decrypted['signing_secret'] ?? null);
                $maskedSecrets['has_custom_header_value'] = $this->hasNonEmptyString($decrypted['custom_header_value'] ?? null);
                break;
        }

        $scopeSummary = 'Alle zugänglichen Geräte';
        if ($scope->mode === NotificationScope::MODE_LOCATIONS) {
            $names = [];
            foreach ($scope->locationIds as $lid) {
                $names[] = $locationNameById[$lid] ?? ('Standort #' . $lid);
            }
            $scopeSummary = 'Standorte: ' . implode(', ', $names);
        } elseif ($scope->mode === NotificationScope::MODE_DEVICES) {
            $names = [];
            foreach ($scope->deviceIds as $did) {
                $names[] = $deviceNameById[$did] ?? ('Gerät #' . $did);
            }
            $scopeSummary = 'Geräte: ' . implode(', ', $names);
        }

        return [
            'id' => $channel->getId(),
            'type' => $type->value,
            'type_label' => $adapter !== null ? $adapter->getLabel() : $type->value,
            'label' => $channel->getLabel(),
            'is_enabled' => $channel->isEnabled(),
            'is_fallback_email' => $channel->isFallbackEmail(),
            'notify_on_down' => $channel->shouldNotifyOnDown(),
            'notify_on_warning' => $channel->shouldNotifyOnWarning(),
            'notify_on_up' => $channel->shouldNotifyOnUp(),
            'repeat_interval_minutes' => $channel->getRepeatIntervalMinutes(),
            'last_error' => $channel->getLastError(),
            'scope' => [
                'mode' => $scope->mode,
                'location_ids' => $scope->locationIds,
                'device_ids' => $scope->deviceIds,
                'summary' => $scopeSummary,
            ],
            'safe_config' => $safeConfig,
            'masked_secrets' => $maskedSecrets,
        ];
    }

    /**
     * @param list<NotificationChannel> $channels
     *
     * @return list<array{
     *     id: int|null,
     *     sent_at: \DateTimeImmutable,
     *     channel_label: string,
     *     device_name: string|null,
     *     event_type: string,
     *     status: string,
     *     error_message: string|null
     * }>
     */
    private function loadRecentLogsForChannels(array $channels): array
    {
        if ($channels === []) {
            return [];
        }

        /** @var list<NotificationLog> $logs */
        $logs = $this->entityManager->createQueryBuilder()
            ->select('l', 'c', 'd')
            ->from(NotificationLog::class, 'l')
            ->leftJoin('l.channel', 'c')
            ->leftJoin('l.device', 'd')
            ->where('l.channel IN (:channels)')
            ->setParameter('channels', $channels)
            ->orderBy('l.sentAt', 'DESC')
            ->addOrderBy('l.id', 'DESC')
            ->setMaxResults(15)
            ->getQuery()
            ->getResult();

        $result = [];
        foreach ($logs as $log) {
            $ch = $log->getChannel();
            $dev = $log->getDevice();
            $result[] = [
                'id' => $log->getId(),
                'sent_at' => $log->getSentAt(),
                'channel_label' => $ch instanceof NotificationChannel ? $ch->getLabel() : 'Gelöschter Kanal',
                'device_name' => $dev instanceof Device ? $dev->getName() : null,
                'event_type' => $log->getEventType()->value,
                'status' => $log->getStatus()->value,
                'error_message' => $log->getErrorMessage(),
            ];
        }

        return $result;
    }

    private function strOrEmpty(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    private function hasNonEmptyString(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '';
    }

    private function extractSafeHostHint(mixed $value): ?string
    {
        if (!is_string($value) || trim($value) === '') {
            return null;
        }

        $parsed = parse_url(trim($value));
        if (!is_array($parsed) || !isset($parsed['host']) || trim($parsed['host']) === '') {
            return null;
        }

        return strtolower(trim($parsed['host']));
    }
}
