<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Account\AccountPageViewBuilder;
use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelNotFoundException;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\Notification\NotificationChannelValidationException;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Application\Service\Notification\NotificationScope;
use App\Domain\Entity\User;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Exception\HttpNotFoundException;
use Throwable;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für benutzereigene Alarmierungskanäle (`/account/channels*`, T6.5).
 *
 * Sowohl `Admin` als auch `Viewer` verwalten hier ausschließlich eigene Kanäle
 * mit strikter Eigentums- & Scope-Prüfung (`NotificationChannelService` + `AuthorizationService`, ASVS V8.2.2).
 * Sensible Zugangsdaten werden im UI strikt maskiert und bei leerem Bearbeitungsfeld beibehalten.
 */
final readonly class NotificationChannelController
{
    /** @var list<string> */
    private const array ALLOWED_FIELDS = [
        'type',
        'label',
        'is_enabled',
        'is_fallback_email',
        'notify_on_down',
        'notify_on_warning',
        'notify_on_up',
        'repeat_interval_minutes',
        'scope_mode',
        'scope_location_ids',
        'scope_device_ids',
        // Adapter-Konfigurationsfelder (alle 8 Adapter)
        'cfg_to',
        'cfg_subject_prefix',
        'cfg_api_token',
        'cfg_user_key',
        'cfg_device',
        'cfg_priority',
        'cfg_sound',
        'cfg_server_url',
        'cfg_topic',
        'cfg_access_token',
        'cfg_clear_access_token',
        'cfg_username',
        'cfg_password',
        'cfg_clear_password',
        'cfg_bot_token',
        'cfg_chat_id',
        'cfg_message_thread_id',
        'cfg_disable_notification',
        'cfg_app_token',
        'cfg_webhook_url',
        'cfg_thread_id',
        'cfg_url',
        'cfg_bearer_token',
        'cfg_clear_bearer_token',
        'cfg_signing_secret',
        'cfg_clear_signing_secret',
        'cfg_custom_header_name',
        'cfg_custom_header_value',
        'cfg_clear_custom_header',
    ];

    public function __construct(
        private NotificationChannelService $channelService,
        private NotificationDispatcher $notificationDispatcher,
        private AccountPageViewBuilder $accountViewBuilder,
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
    }

    public function listChannels(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$user instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        if (!$this->wantsJson($request)) {
            return $response->withStatus(302)->withHeader('Location', '/account#channels');
        }

        $channels = $this->channelService->listForUser($user);
        $projected = array_map(
            fn ($channel): array => $this->accountViewBuilder->projectChannelMasked($channel),
            $channels,
        );

        return $this->json($response, 200, ['channels' => $projected]);
    }

    public function createChannel(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $input = $this->extractAllowed($request, self::ALLOWED_FIELDS);
        $rawType = is_string($input['type'] ?? null) ? strtolower(trim($input['type'])) : '';
        $type = NotificationChannelType::tryFrom($rawType);

        if (!$type instanceof NotificationChannelType) {
            return $this->handleValidationFailure($request, $response, $user, $session, ['Bitte einen gültigen Alarmierungskanal-Typ auswählen.'], $input);
        }

        $channelInput = $this->buildChannelInput($type, $input, existingConfig: []);

        try {
            $created = $this->channelService->create($user, $channelInput, $this->getRemoteIp($request));
        } catch (NotificationChannelValidationException $exception) {
            return $this->handleValidationFailure($request, $response, $user, $session, $exception->getErrors(), $input);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 201, [
                'channel' => $this->accountViewBuilder->projectChannelMasked($created),
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=channel_created#channels');
    }

    /**
     * @param array<string, string> $args
     */
    public function updateChannel(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $channelId = $this->parseId($args['id'] ?? '');
        if ($channelId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Kanal-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $ip = $this->getRemoteIp($request);
        try {
            $existingChannel = $this->channelService->getOwnedForUser($user, $channelId, $ip);
        } catch (NotificationChannelNotFoundException) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => 'Alarmierungskanal wurde nicht gefunden.', 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        $existingConfig = [];
        try {
            $existingConfig = $this->channelService->decryptConfig($existingChannel);
        } catch (Throwable) {
            $existingConfig = [];
        }

        $input = $this->extractAllowed($request, self::ALLOWED_FIELDS);
        $channelInput = $this->buildChannelInput($existingChannel->getType(), $input, $existingConfig);

        try {
            $updated = $this->channelService->update($user, $channelId, $channelInput, $ip);
        } catch (NotificationChannelValidationException $exception) {
            return $this->handleValidationFailure($request, $response, $user, $session, $exception->getErrors(), []);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, [
                'channel' => $this->accountViewBuilder->projectChannelMasked($updated),
            ]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=channel_updated#channels');
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteChannel(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$user instanceof User) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $channelId = $this->parseId($args['id'] ?? '');
        if ($channelId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Kanal-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        try {
            $this->channelService->delete($user, $channelId, $this->getRemoteIp($request));
        } catch (NotificationChannelNotFoundException) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => 'Alarmierungskanal wurde nicht gefunden.', 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deleted', 'channel_id' => $channelId]);
        }

        return $response->withStatus(303)->withHeader('Location', '/account?notice=channel_deleted#channels');
    }

    /**
     * @param array<string, string> $args
     */
    public function testChannel(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $user = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        $session = $request->getAttribute(SessionMiddleware::ATTRIBUTE_SESSION);
        if (!$user instanceof User || !$session instanceof UserSession) {
            return $this->wantsJson($request)
                ? $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401])
                : $response->withStatus(302)->withHeader('Location', '/login');
        }

        $channelId = $this->parseId($args['id'] ?? '');
        if ($channelId === null) {
            return $this->wantsJson($request)
                ? $this->json($response, 400, ['error' => 'Ungültige Kanal-ID.', 'status' => 400])
                : throw new HttpNotFoundException($request);
        }

        $ip = $this->getRemoteIp($request);
        try {
            $channel = $this->channelService->getOwnedForUser($user, $channelId, $ip);
        } catch (NotificationChannelNotFoundException) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => 'Alarmierungskanal wurde nicht gefunden.', 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        $log = $this->notificationDispatcher->sendTestNotification($user, $channel, $ip);
        $ok = $log->getStatus() === NotificationDeliveryStatus::Sent;

        if ($this->wantsJson($request)) {
            return $this->json($response, $ok ? 200 : 422, [
                'ok' => $ok,
                'status' => $log->getStatus()->value,
                'error' => $log->getErrorMessage(),
            ]);
        }

        $flash = [
            [
                'type' => $ok ? 'success' : 'danger',
                'message' => $ok
                    ? sprintf('Testbenachrichtigung über „%s“ wurde erfolgreich zugestellt.', $channel->getLabel())
                    : sprintf('Testbenachrichtigung über „%s“ fehlgeschlagen: %s', $channel->getLabel(), $log->getErrorMessage() ?? 'Unbekannter Fehler'),
            ],
        ];

        $context = $this->accountViewBuilder->build(
            user: $user,
            session: $session,
            csrfToken: $this->getCsrfToken($request),
            flashMessages: $flash,
        );

        return $this->html($response, $ok ? 200 : 422, 'account/index.html.twig', $context);
    }

    /**
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existingConfig
     */
    private function buildChannelInput(NotificationChannelType $type, array $input, array $existingConfig): NotificationChannelInput
    {
        $label = is_string($input['label'] ?? null) ? $input['label'] : '';
        $isEnabled = $this->toBool($input['is_enabled'] ?? true);
        $isFallbackEmail = $this->toBool($input['is_fallback_email'] ?? false);
        $notifyOnDown = $this->toBool($input['notify_on_down'] ?? false);
        $notifyOnWarning = $this->toBool($input['notify_on_warning'] ?? false);
        $notifyOnUp = $this->toBool($input['notify_on_up'] ?? false);
        $repeatRaw = $input['repeat_interval_minutes'] ?? 0;
        $repeatMinutes = is_int($repeatRaw)
            ? $repeatRaw
            : (is_string($repeatRaw) && preg_match('/^-?\d+$/', trim($repeatRaw)) === 1 ? (int) trim($repeatRaw) : 0);

        $scopeMode = is_string($input['scope_mode'] ?? null) ? strtolower(trim($input['scope_mode'])) : NotificationScope::MODE_ALL;
        $scope = match ($scopeMode) {
            NotificationScope::MODE_LOCATIONS => [
                'mode' => NotificationScope::MODE_LOCATIONS,
                'location_ids' => $this->extractIntList($input['scope_location_ids'] ?? []),
            ],
            NotificationScope::MODE_DEVICES => [
                'mode' => NotificationScope::MODE_DEVICES,
                'device_ids' => $this->extractIntList($input['scope_device_ids'] ?? []),
            ],
            default => ['mode' => NotificationScope::MODE_ALL],
        };

        $config = $this->buildAdapterConfig($type, $input, $existingConfig);

        return new NotificationChannelInput(
            type: $type,
            label: $label,
            config: $config,
            isEnabled: $isEnabled,
            isFallbackEmail: $isFallbackEmail,
            notifyOnDown: $notifyOnDown,
            notifyOnWarning: $notifyOnWarning,
            notifyOnUp: $notifyOnUp,
            repeatIntervalMinutes: $repeatMinutes,
            scope: $scope,
        );
    }

    /**
     * Erstellt die typspezifische Adapter-Konfiguration und behält gespeicherte Secrets bei leerem Eingabefeld bei.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $existing
     *
     * @return array<string, mixed>
     */
    private function buildAdapterConfig(NotificationChannelType $type, array $input, array $existing): array
    {
        return match ($type) {
            NotificationChannelType::Email => $this->filterNonNull([
                'to' => $this->strOrNull($input['cfg_to'] ?? null),
                'subject_prefix' => $this->strOrNull($input['cfg_subject_prefix'] ?? null),
            ]),
            NotificationChannelType::Pushover => $this->filterNonNull([
                'api_token' => $this->secretOrExisting($input['cfg_api_token'] ?? null, $existing['api_token'] ?? null),
                'user_key' => $this->secretOrExisting($input['cfg_user_key'] ?? null, $existing['user_key'] ?? null),
                'device' => $this->strOrNull($input['cfg_device'] ?? null),
                'priority' => $this->strOrNull($input['cfg_priority'] ?? null),
                'sound' => $this->strOrNull($input['cfg_sound'] ?? null),
            ]),
            NotificationChannelType::Ntfy => $this->filterNonNull([
                'server_url' => $this->strOrNull($input['cfg_server_url'] ?? null),
                'topic' => $this->strOrNull($input['cfg_topic'] ?? null),
                'access_token' => $this->toBool($input['cfg_clear_access_token'] ?? false)
                    ? null
                    : $this->secretOrExisting($input['cfg_access_token'] ?? null, $existing['access_token'] ?? null),
                'username' => $this->strOrNull($input['cfg_username'] ?? null),
                'password' => $this->toBool($input['cfg_clear_password'] ?? false)
                    ? null
                    : $this->secretOrExisting($input['cfg_password'] ?? null, $existing['password'] ?? null),
                'priority' => $this->strOrNull($input['cfg_priority'] ?? null),
            ]),
            NotificationChannelType::Telegram => $this->filterNonNull([
                'bot_token' => $this->secretOrExisting($input['cfg_bot_token'] ?? null, $existing['bot_token'] ?? null),
                'chat_id' => $this->strOrNull($input['cfg_chat_id'] ?? null),
                'message_thread_id' => $this->strOrNull($input['cfg_message_thread_id'] ?? null),
                'disable_notification' => $this->toBool($input['cfg_disable_notification'] ?? false),
            ]),
            NotificationChannelType::Gotify => $this->filterNonNull([
                'server_url' => $this->strOrNull($input['cfg_server_url'] ?? null),
                'app_token' => $this->secretOrExisting($input['cfg_app_token'] ?? null, $existing['app_token'] ?? null),
                'priority' => $this->strOrNull($input['cfg_priority'] ?? null),
            ]),
            NotificationChannelType::Discord => $this->filterNonNull([
                'webhook_url' => $this->secretOrExisting($input['cfg_webhook_url'] ?? null, $existing['webhook_url'] ?? null),
                'username' => $this->strOrNull($input['cfg_username'] ?? null),
                'thread_id' => $this->strOrNull($input['cfg_thread_id'] ?? null),
            ]),
            NotificationChannelType::Slack => $this->filterNonNull([
                'webhook_url' => $this->secretOrExisting($input['cfg_webhook_url'] ?? null, $existing['webhook_url'] ?? null),
            ]),
            NotificationChannelType::Webhook => $this->filterNonNull([
                'url' => $this->secretOrExisting($input['cfg_url'] ?? null, $existing['url'] ?? null),
                'bearer_token' => $this->toBool($input['cfg_clear_bearer_token'] ?? false)
                    ? null
                    : $this->secretOrExisting($input['cfg_bearer_token'] ?? null, $existing['bearer_token'] ?? null),
                'signing_secret' => $this->toBool($input['cfg_clear_signing_secret'] ?? false)
                    ? null
                    : $this->secretOrExisting($input['cfg_signing_secret'] ?? null, $existing['signing_secret'] ?? null),
                'custom_header_name' => $this->toBool($input['cfg_clear_custom_header'] ?? false)
                    ? null
                    : $this->strOrNull($input['cfg_custom_header_name'] ?? null),
                'custom_header_value' => $this->toBool($input['cfg_clear_custom_header'] ?? false)
                    ? null
                    : $this->secretOrExisting($input['cfg_custom_header_value'] ?? null, $existing['custom_header_value'] ?? null),
            ]),
        };
    }

    /**
     * @param list<string> $errors
     * @param array<string, mixed> $draft
     */
    private function handleValidationFailure(
        ServerRequestInterface $request,
        ResponseInterface $response,
        User $user,
        UserSession $session,
        array $errors,
        array $draft,
    ): ResponseInterface {
        if ($this->wantsJson($request)) {
            return $this->json($response, 422, [
                'error' => $errors[0] ?? 'Alarmierungskanal ungültig.',
                'errors' => $errors,
            ]);
        }

        // Niemals eingegebene Secrets in den Entwurf für die HTML-Antwort zurückspiegeln
        $safeDraft = [
            'type' => is_string($draft['type'] ?? null) ? $draft['type'] : 'email',
            'label' => is_string($draft['label'] ?? null) ? $draft['label'] : '',
            'scope_mode' => is_string($draft['scope_mode'] ?? null) ? $draft['scope_mode'] : 'all',
            'cfg_to' => is_string($draft['cfg_to'] ?? null) ? $draft['cfg_to'] : '',
            'cfg_subject_prefix' => is_string($draft['cfg_subject_prefix'] ?? null) ? $draft['cfg_subject_prefix'] : '',
            'cfg_server_url' => is_string($draft['cfg_server_url'] ?? null) ? $draft['cfg_server_url'] : '',
            'cfg_topic' => is_string($draft['cfg_topic'] ?? null) ? $draft['cfg_topic'] : '',
            'cfg_chat_id' => is_string($draft['cfg_chat_id'] ?? null) ? $draft['cfg_chat_id'] : '',
            'cfg_username' => is_string($draft['cfg_username'] ?? null) ? $draft['cfg_username'] : '',
            'cfg_device' => is_string($draft['cfg_device'] ?? null) ? $draft['cfg_device'] : '',
            'cfg_custom_header_name' => is_string($draft['cfg_custom_header_name'] ?? null) ? $draft['cfg_custom_header_name'] : '',
        ];

        $context = $this->accountViewBuilder->build(
            user: $user,
            session: $session,
            csrfToken: $this->getCsrfToken($request),
            formErrors: $errors,
            errorSection: 'channels',
            channelDraft: $safeDraft,
        );

        return $this->html($response, 422, 'account/index.html.twig', $context);
    }

    private function secretOrExisting(mixed $submitted, mixed $existing): ?string
    {
        if (is_string($submitted) && trim($submitted) !== '') {
            return $submitted;
        }

        return is_string($existing) && trim($existing) !== '' ? $existing : null;
    }

    private function strOrNull(mixed $value): ?string
    {
        if (!is_string($value)) {
            return null;
        }
        $trimmed = trim($value);

        return $trimmed !== '' ? $trimmed : null;
    }

    /**
     * @param array<string, mixed> $values
     *
     * @return array<string, mixed>
     */
    private function filterNonNull(array $values): array
    {
        $filtered = [];
        foreach ($values as $k => $v) {
            if ($v !== null) {
                $filtered[$k] = $v;
            }
        }

        return $filtered;
    }

    /**
     * @return list<int>
     */
    private function extractIntList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $ids = [];
        foreach ($raw as $item) {
            if (is_int($item) && $item > 0) {
                $ids[] = $item;
            } elseif (is_string($item) && preg_match('/^[1-9]\d*$/', trim($item)) === 1) {
                $ids[] = (int) trim($item);
            }
        }

        return array_values(array_unique($ids));
    }

    /**
     * @param list<string> $allowed
     *
     * @return array<string, mixed>
     */
    private function extractAllowed(ServerRequestInterface $request, array $allowed): array
    {
        $raw = $request->getParsedBody();
        /** @var array<string, mixed> $arr */
        $arr = is_array($raw) ? $raw : [];

        return $this->authorizationService->filterAllowedInputFields($arr, $allowed);
    }

    private function parseId(string $raw): ?int
    {
        return preg_match('/^[1-9]\d*$/', $raw) === 1 ? (int) $raw : null;
    }

    private function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return $value === 1;
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function getCsrfToken(ServerRequestInterface $request): string
    {
        $token = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        return is_string($token) ? $token : '';
    }

    private function getRemoteIp(ServerRequestInterface $request): string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : '127.0.0.1';
    }

    /**
     * @param array<string, mixed> $context
     */
    private function html(ResponseInterface $response, int $statusCode, string $template, array $context): ResponseInterface
    {
        $html = $this->twig->render($template, $context);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($html);

        return $response;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
