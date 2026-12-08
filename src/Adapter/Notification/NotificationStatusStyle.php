<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Domain\Enum\NotificationEventType;

/**
 * Konsistente Status-Farb- und Schweregrad-Zuordnung für Benachrichtigungs-Adapter (T5.3).
 */
final readonly class NotificationStatusStyle
{
    private function __construct(
        public string $hexColor,
        public int $decimalColor,
        public string $severity,
        public string $label,
    ) {
    }

    public static function forEventType(NotificationEventType $eventType): self
    {
        return match ($eventType) {
            NotificationEventType::Down => new self('#DC2626', 0xDC2626, 'critical', 'Ausfall (DOWN)'),
            NotificationEventType::Warning => new self('#D97706', 0xD97706, 'warning', 'Warnung (WARNING)'),
            NotificationEventType::Up => new self('#16A34A', 0x16A34A, 'ok', 'Wiederhergestellt (UP)'),
            NotificationEventType::Reminder => new self('#EA580C', 0xEA580C, 'critical', 'Erinnerung (REMINDER)'),
            NotificationEventType::Digest => new self('#2563EB', 0x2563EB, 'info', 'Tagesbericht (DIGEST)'),
            NotificationEventType::Test => new self('#0284C7', 0x0284C7, 'info', 'Testbenachrichtigung (TEST)'),
        };
    }

    public static function sanitizeSingleLine(string $value): string
    {
        $cleaned = preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? trim($cleaned) : '';
    }

    public static function sanitizeMultiline(string $value): string
    {
        return str_replace("\0", '', $value);
    }

    public static function isSafeHttpsUrl(?string $url): bool
    {
        if ($url === null) {
            return false;
        }

        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\x00-\x1F\x7F\s]/', $trimmed) === 1) {
            return false;
        }

        $parts = parse_url($trimmed);

        return is_array($parts)
            && strtolower($parts['scheme'] ?? '') === 'https'
            && isset($parts['host'])
            && trim($parts['host']) !== ''
            && !isset($parts['user'])
            && !isset($parts['pass']);
    }
}
