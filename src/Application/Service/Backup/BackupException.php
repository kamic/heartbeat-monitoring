<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use RuntimeException;

/**
 * Fehler bei Backup-Erstellung, -Prüfung oder -Wiederherstellung.
 */
final class BackupException extends RuntimeException
{
}
