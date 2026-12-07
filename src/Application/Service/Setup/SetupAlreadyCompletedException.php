<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

use RuntimeException;

/**
 * Wird ausgelöst, wenn der Erst-Setup-Assistent nach abgeschlossenem Setup erneut aufgerufen wird.
 */
final class SetupAlreadyCompletedException extends RuntimeException
{
}
