<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

/**
 * Ergebnis-Zusammenfassung eines `CheckEvaluatorService`-Durchlaufs (T5.4).
 */
final readonly class CheckEvaluationResult
{
    /**
     * @param list<int> $markedDownDeviceIds IDs der Geräte, die in diesem Lauf neu auf `DOWN` gesetzt wurden
     */
    public function __construct(
        public int $checkedDevices = 0,
        public int $markedDown = 0,
        public int $pausedSkipped = 0,
        public int $newSkipped = 0,
        public int $remindersSent = 0,
        public int $notificationsSent = 0,
        public int $errors = 0,
        public array $markedDownDeviceIds = [],
    ) {
    }
}
