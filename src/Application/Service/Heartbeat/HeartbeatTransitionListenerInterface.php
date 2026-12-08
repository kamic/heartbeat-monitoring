<?php

declare(strict_types=1);

namespace App\Application\Service\Heartbeat;

/**
 * Erweiterungspunkt für nachgelagerte Komponenten (z. B. `NotificationDispatcher` in T5.1),
 * die über Status-Übergänge und Recovery-Events informiert werden.
 */
interface HeartbeatTransitionListenerInterface
{
    public function onStatusTransition(HeartbeatStatusTransitionEvent $event): void;
}
