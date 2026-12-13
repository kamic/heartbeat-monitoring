<?php

declare(strict_types=1);

namespace App\Infrastructure\CloudBackup;

use RuntimeException;

/**
 * Fehler bei Cloud-Backup-Speicheroperationen (Auth, Netzwerk, Provider-API).
 */
final class CloudBackupException extends RuntimeException
{
}
