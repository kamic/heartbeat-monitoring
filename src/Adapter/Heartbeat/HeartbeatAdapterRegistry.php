<?php

declare(strict_types=1);

namespace App\Adapter\Heartbeat;

use App\Application\Service\SettingsService;
use App\Domain\Enum\HeartbeatAdapterType;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Zentrale Registry für alle modularen Heartbeat-Adapter inkl. Endpunkt-Toggles aus `app_settings` (T4.1).
 *
 * Sicherheitsgarantien (OWASP ASVS 5.0.0 V4.1.1, V13.4.5, V15.2.3):
 * - Fail-Closed: Nicht registrierte oder in `app_settings` deaktivierte Adapter gelten als deaktiviert.
 * - Deaktivierte HTTP-Endpunkte liefern strikt `404 Not Found` mit explizitem `Content-Type; charset=UTF-8`
 *   ohne Informationen über interne Endpunkte oder Konfigurationen preiszugeben.
 */
final class HeartbeatAdapterRegistry
{
    /**
     * Kanonische Zuordnung zwischen Adapter-Typ und `app_settings`-Toggle-Schlüssel.
     *
     * @var array<string, string>
     */
    private const array SETTING_KEY_MAP = [
        HeartbeatAdapterType::Healthchecks->value => SettingsService::KEY_ENDPOINT_HEALTHCHECKS,
        HeartbeatAdapterType::UptimeKuma->value => SettingsService::KEY_ENDPOINT_UPTIME_KUMA,
        HeartbeatAdapterType::CustomApi->value => SettingsService::KEY_ENDPOINT_CUSTOM_API,
        HeartbeatAdapterType::Webhook->value => SettingsService::KEY_ENDPOINT_WEBHOOK,
        HeartbeatAdapterType::Email->value => SettingsService::KEY_ENDPOINT_EMAIL_IMAP,
    ];

    /** @var array<string, HeartbeatAdapterInterface> */
    private array $adapters = [];

    /**
     * @param iterable<HeartbeatAdapterInterface> $adapters
     */
    public function __construct(
        private readonly SettingsService $settingsService,
        iterable $adapters = [],
    ) {
        foreach ($adapters as $adapter) {
            $this->register($adapter);
        }
    }

    public static function getSettingKeyForType(HeartbeatAdapterType $type): string
    {
        return self::SETTING_KEY_MAP[$type->value];
    }

    public function register(HeartbeatAdapterInterface $adapter): void
    {
        $typeKey = $adapter->getType()->value;
        if (isset($this->adapters[$typeKey])) {
            throw new InvalidArgumentException(sprintf('Heartbeat-Adapter "%s" ist bereits registriert.', $typeKey));
        }

        $this->adapters[$typeKey] = $adapter;
    }

    public function has(HeartbeatAdapterType $type): bool
    {
        return isset($this->adapters[$type->value]);
    }

    public function get(HeartbeatAdapterType $type): ?HeartbeatAdapterInterface
    {
        return $this->adapters[$type->value] ?? null;
    }

    /**
     * @return list<HeartbeatAdapterInterface>
     */
    public function getAll(): array
    {
        return array_values($this->adapters);
    }

    /**
     * Gibt alle registrierten UND derzeit in `app_settings` aktivierten Adapter zurück.
     *
     * @return list<HeartbeatAdapterInterface>
     */
    public function getEnabled(): array
    {
        $enabled = [];
        foreach ($this->adapters as $adapter) {
            if ($this->isEnabled($adapter->getType())) {
                $enabled[] = $adapter;
            }
        }

        return $enabled;
    }

    /**
     * Prüft, ob ein Adapter registriert UND über seinen `app_settings`-Toggle aktiviert ist.
     */
    public function isEnabled(HeartbeatAdapterType $type): bool
    {
        $adapter = $this->adapters[$type->value] ?? null;
        if (!$adapter instanceof HeartbeatAdapterInterface) {
            return false;
        }

        return $this->settingsService->getBool($adapter->getSettingKey(), false);
    }

    /**
     * Prüft ausschließlich den `app_settings`-Toggle für einen Adapter-Typ (auch wenn noch nicht registriert).
     */
    public function isSettingEnabled(HeartbeatAdapterType $type): bool
    {
        $adapter = $this->adapters[$type->value] ?? null;
        $settingKey = $adapter instanceof HeartbeatAdapterInterface
            ? $adapter->getSettingKey()
            : self::SETTING_KEY_MAP[$type->value];

        return $this->settingsService->getBool($settingKey, false);
    }

    /**
     * Leitet eine HTTP-Anfrage an den zugehörigen HTTP-Adapter weiter.
     *
     * Liefert `404 Not Found` (mit `Content-Type: application/json; charset=UTF-8`, ASVS V4.1.1 / V13.4.5),
     * wenn der Adapter nicht registriert, kein HTTP-Adapter oder in `app_settings` deaktiviert ist.
     *
     * @param array<string, string> $routeArgs
     */
    public function dispatchHttp(
        HeartbeatAdapterType $type,
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $routeArgs = [],
    ): ResponseInterface {
        $adapter = $this->adapters[$type->value] ?? null;
        if (
            !$adapter instanceof HttpHeartbeatAdapterInterface
            || !$adapter->isHttpEndpoint()
            || !$this->isEnabled($type)
        ) {
            return $this->buildNotFoundResponse($response, strtoupper($request->getMethod()) === 'HEAD');
        }

        return $adapter->handleHttpRequest($request, $response, $routeArgs);
    }

    /**
     * Erstellt eine generische `404 Not Found`-Antwort ohne Informationsleck (ASVS V4.1.1, V13.4.5).
     */
    public function buildNotFoundResponse(ResponseInterface $response, bool $isHead = false): ResponseInterface
    {
        $payload = json_encode(['error' => 'Not Found', 'status' => 404], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus(404)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');

        if (!$isHead) {
            $response->getBody()->write($payload !== false ? $payload : '{"error":"Not Found","status":404}');
        }

        return $response;
    }

    /**
     * Gibt eine Status-Übersicht aller bekannten Adapter-Typen für das Admin-UI zurück.
     *
     * @return list<array{type: string, setting_key: string, label: string, description: string, is_http: bool, is_registered: bool, is_enabled: bool}>
     */
    public function getStatusOverview(): array
    {
        $overview = [];
        foreach (HeartbeatAdapterType::cases() as $type) {
            $adapter = $this->adapters[$type->value] ?? null;
            $settingKey = $adapter instanceof HeartbeatAdapterInterface
                ? $adapter->getSettingKey()
                : self::SETTING_KEY_MAP[$type->value];

            $overview[] = [
                'type' => $type->value,
                'setting_key' => $settingKey,
                'label' => $adapter?->getLabel() ?? $type->value,
                'description' => $adapter?->getDescription() ?? '',
                'is_http' => $adapter?->isHttpEndpoint() ?? ($type !== HeartbeatAdapterType::Email),
                'is_registered' => $adapter instanceof HeartbeatAdapterInterface,
                'is_enabled' => $this->isEnabled($type),
            ];
        }

        return $overview;
    }
}
