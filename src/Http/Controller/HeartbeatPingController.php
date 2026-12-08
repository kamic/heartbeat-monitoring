<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Domain\Enum\HeartbeatAdapterType;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Zustandsloser HTTP-Controller für alle modularen Heartbeat-Eingangsadapter (ADR-03, ADR-07).
 *
 * Alle Anfragen werden über `HeartbeatAdapterRegistry::dispatchHttp()` geleitet, sodass
 * deaktivierte Endpunkte konsistent `404 Not Found` ohne Informationsleck liefern (ASVS V13.4.5).
 */
final readonly class HeartbeatPingController
{
    public function __construct(
        private HeartbeatAdapterRegistry $adapterRegistry,
    ) {
    }

    /**
     * Adapter 1 – Healthchecks.io (`/ping`, `/ping/{uuid}`, `/ping/{ping_key}/{slug}`, ...).
     *
     * @param array<string, string> $args
     */
    public function healthchecks(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $args = [],
    ): ResponseInterface {
        return $this->adapterRegistry->dispatchHttp(
            HeartbeatAdapterType::Healthchecks,
            $request,
            $response,
            $args,
        );
    }

    /**
     * Adapter 2 – Uptime Kuma Push (`/api/push/{token}` sowie `/api/push` mit Bearer).
     *
     * @param array<string, string> $args
     */
    public function uptimeKuma(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $args = [],
    ): ResponseInterface {
        return $this->adapterRegistry->dispatchHttp(
            HeartbeatAdapterType::UptimeKuma,
            $request,
            $response,
            $args,
        );
    }

    /**
     * Adapter 3 – Eigener Custom-JSON-Metrik-Endpunkt (`/api/v1/heartbeat` & `/api/v1/heartbeat/{token}`).
     *
     * @param array<string, string> $args
     */
    public function customApi(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $args = [],
    ): ResponseInterface {
        return $this->adapterRegistry->dispatchHttp(
            HeartbeatAdapterType::CustomApi,
            $request,
            $response,
            $args,
        );
    }

    /**
     * Adapter 4 – Generischer Webhook (`/webhook/{token}` & optional `/webhook` mit Bearer).
     *
     * @param array<string, string> $args
     */
    public function webhook(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $args = [],
    ): ResponseInterface {
        return $this->adapterRegistry->dispatchHttp(
            HeartbeatAdapterType::Webhook,
            $request,
            $response,
            $args,
        );
    }
}
