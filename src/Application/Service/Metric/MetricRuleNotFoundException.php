<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use RuntimeException;

/**
 * Wird ausgelöst, wenn eine angeforderte Metrik-Regel nicht existiert oder nicht zum Gerät gehört.
 */
final class MetricRuleNotFoundException extends RuntimeException
{
    public function __construct(string $message = 'Metrik-Regel wurde nicht gefunden.')
    {
        parent::__construct($message);
    }
}
