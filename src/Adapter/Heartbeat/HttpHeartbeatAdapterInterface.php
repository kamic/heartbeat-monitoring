<?php

declare(strict_types=1);

namespace App\Adapter\Heartbeat;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Erweiterter Vertrag für HTTP-basierte Heartbeat-Eingangsadapter (T4.2–T4.5).
 */
interface HttpHeartbeatAdapterInterface extends HeartbeatAdapterInterface
{
    /**
     * Verarbeitet eine eingehende HTTP-Heartbeat-Anfrage für diesen Adapter.
     *
     * @param array<string, string> $routeArgs
     */
    public function handleHttpRequest(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $routeArgs = [],
    ): ResponseInterface;
}
