<?php

declare(strict_types=1);

namespace App\Domain\Enum;

/**
 * Signal-Typ eines eingehenden Heartbeat-Pings.
 */
enum PingSignalType: string
{
    case Success = 'success';
    case Start = 'start';
    case Fail = 'fail';
    case Log = 'log';
    case Ignored = 'ignored';
}
