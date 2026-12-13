<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use App\Adapter\Notification\NotificationMessage;
use App\Adapter\Notification\NotificationStatusStyle;
use App\Application\Service\System\FormattedTimestamp;
use App\Domain\Enum\NotificationEventType;
use Twig\Environment as TwigEnvironment;
use Twig\Loader\FilesystemLoader;

/**
 * Rendert alle System-E-Mails im einheitlichen Design des Web-UIs (HTML + Klartext + Inline-CID-Icons, E-010).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.1: Strikte kontextgerechte HTML-Kodierung über Twig-Auto-Escaping (`html`)
 * - V3.4.3: 0 externe Bild-/Font-/CSS-Requests (alle Icons lokal als Inline-CID-PNGs)
 */
final readonly class SystemMailRenderer
{
    private const array ICON_FILES = [
        'brand-mark' => 'brand-mark.png',
        'status-up' => 'status-up.png',
        'status-down' => 'status-down.png',
        'status-warning' => 'status-warning.png',
        'status-reminder' => 'status-reminder.png',
        'status-info' => 'status-info.png',
        'status-shield' => 'status-shield.png',
        'meta-clock' => 'meta-clock.png',
        'meta-location' => 'meta-location.png',
        'meta-server' => 'meta-server.png',
    ];

    public function __construct(
        private TwigEnvironment $twig,
        private string $iconsDir,
    ) {
    }

    public static function createDefault(): self
    {
        $root = dirname(__DIR__, 3);
        $loader = new FilesystemLoader($root . '/templates');
        $twig = new TwigEnvironment($loader, [
            'autoescape' => 'html',
            'strict_variables' => true,
            'cache' => false,
        ]);

        return new self($twig, $root . '/resources/mail/icons');
    }

    public function renderNotification(
        NotificationMessage $message,
        string $appName,
        FormattedTimestamp $timestamp,
    ): RenderedEmail {
        $isSecurityAlert = isset($message->context['cve_count']);
        $badge = $this->resolveBadgeStyle($message->eventType, $isSecurityAlert);

        $fallbackFromLabel = isset($message->context['fallback_from_channel_label']) && is_string($message->context['fallback_from_channel_label'])
            ? trim($message->context['fallback_from_channel_label'])
            : null;
        $fallbackFromType = isset($message->context['fallback_from_channel_type']) && is_string($message->context['fallback_from_channel_type'])
            ? trim($message->context['fallback_from_channel_type'])
            : null;

        $isDeviceMessage = $message->device !== null || isset($message->context['device_name']);
        $locationName = $this->stringFromContext($message->context, 'location_name')
            ?? ($message->device !== null ? $message->device->getLocation()->getName() : null);
        $deviceName = $this->stringFromContext($message->context, 'device_name')
            ?? ($message->device !== null ? $message->device->getName() : null);
        $placement = $this->stringFromContext($message->context, 'placement')
            ?? ($message->device !== null ? $message->device->getPlacement() : null);
        $statusRaw = $this->stringFromContext($message->context, 'status')
            ?? ($message->device !== null ? $message->device->getStatus()->value : null);
        $reason = $this->stringFromContext($message->context, 'reason');
        $metricSummariesRaw = $this->stringFromContext($message->context, 'metric_summaries');
        $metricSummaries = $metricSummariesRaw !== null
            ? array_values(array_filter(array_map('trim', explode(';', $metricSummariesRaw)), static fn (string $s): bool => $s !== ''))
            : [];

        $channelLabel = $this->stringFromContext($message->context, 'channel_label');
        $channelType = $this->stringFromContext($message->context, 'channel_type');

        $safeDeviceUrl = NotificationStatusStyle::isSafeHttpsUrl($message->deviceUrl)
            ? trim((string) $message->deviceUrl)
            : null;

        $cleanHeadline = $this->stripLeadingTag($message->title);
        $preheader = sprintf('%s · %s · %s', $badge['label'], $cleanHeadline, $timestamp->localFormatted);

        $usedIcons = ['brand-mark', $badge['icon'], 'meta-clock'];
        if ($locationName !== null) {
            $usedIcons[] = 'meta-location';
        }
        if ($deviceName !== null) {
            $usedIcons[] = 'meta-server';
        }

        $bodyParagraphs = $this->splitPlainLines($message->body);

        $html = $this->twig->render('mail/notification.html.twig', [
            'app_name' => $appName,
            'subject' => $message->title,
            'headline' => $cleanHeadline,
            'preheader' => $preheader,
            'badge' => $badge,
            'timestamp' => $timestamp,
            'is_device_message' => $isDeviceMessage,
            'is_security_alert' => $isSecurityAlert,
            'is_test' => $message->eventType === NotificationEventType::Test,
            'fallback_from_label' => $fallbackFromLabel,
            'fallback_from_type' => $fallbackFromType,
            'location_name' => $locationName,
            'device_name' => $deviceName,
            'placement' => $placement,
            'status_label' => $statusRaw !== null ? $this->translateDeviceStatus($statusRaw) : null,
            'reason' => $reason,
            'metric_summaries' => $metricSummaries,
            'channel_label' => $channelLabel,
            'channel_type' => $channelType,
            'body_lines' => $bodyParagraphs,
            'cta_url' => $safeDeviceUrl,
            'cta_label' => 'Details im Monitoring öffnen',
        ]);

        $textBody = $message->body;
        if ($safeDeviceUrl !== null) {
            $textBody .= "\n\nDetails: " . $safeDeviceUrl;
        }

        return new RenderedEmail(
            htmlBody: $html,
            textBody: $textBody,
            embeddedImages: $this->resolveEmbeddedImages($usedIcons),
        );
    }

    public function renderDailyDigest(DailyDigestMailData $data): RenderedEmail
    {
        $hasProblems = $data->counts['down'] > 0 || $data->counts['warning'] > 0;
        $badge = $data->counts['down'] > 0
            ? $this->resolveBadgeStyle(NotificationEventType::Down, false, 'Ausfälle aktiv')
            : ($data->counts['warning'] > 0
                ? $this->resolveBadgeStyle(NotificationEventType::Warning, false, 'Warnungen aktiv')
                : $this->resolveBadgeStyle(NotificationEventType::Up, false, 'Alle Systeme OK'));

        $usedIcons = ['brand-mark', $badge['icon'], 'meta-clock'];
        if ($data->locations !== []) {
            $usedIcons[] = 'meta-location';
        }
        if ($data->adminUpdateSection !== null && trim($data->adminUpdateSection) !== '') {
            $usedIcons[] = 'status-shield';
        }

        $preheader = sprintf(
            'Tagesbericht: %d OK, %d Warnung, %d Ausfall (%d Geräte)',
            $data->counts['up'],
            $data->counts['warning'],
            $data->counts['down'],
            $data->totalDevices,
        );

        $updateLines = $data->adminUpdateSection !== null && trim($data->adminUpdateSection) !== ''
            ? $this->splitPlainLines($data->adminUpdateSection)
            : [];

        $html = $this->twig->render('mail/digest.html.twig', [
            'app_name' => $data->appName,
            'subject' => sprintf('[%s] Täglicher Statusbericht', $data->appName),
            'headline' => 'Täglicher Statusbericht',
            'preheader' => $preheader,
            'badge' => $badge,
            'timestamp' => $data->timestamp,
            'total_devices' => $data->totalDevices,
            'counts' => $data->counts,
            'has_problems' => $hasProblems,
            'problem_devices' => $data->problemDevices,
            'locations' => $data->locations,
            'update_lines' => $updateLines,
        ]);

        return new RenderedEmail(
            htmlBody: $html,
            textBody: $this->buildDigestPlainText($data),
            embeddedImages: $this->resolveEmbeddedImages($usedIcons),
        );
    }

    public function renderSmtpTest(
        string $appName,
        FormattedTimestamp $timestamp,
        string $recipientEmail,
    ): RenderedEmail {
        $badge = $this->resolveBadgeStyle(NotificationEventType::Up, false, 'SMTP-Test erfolgreich');
        $usedIcons = ['brand-mark', $badge['icon'], 'meta-clock'];

        $html = $this->twig->render('mail/smtp_test.html.twig', [
            'app_name' => $appName,
            'subject' => sprintf('[TEST] %s – SMTP-Verbindungstest', $appName),
            'headline' => 'SMTP-Verbindungstest erfolgreich',
            'preheader' => sprintf('Der SMTP-Verbindungstest von %s war erfolgreich (%s).', $appName, $timestamp->localFormatted),
            'badge' => $badge,
            'timestamp' => $timestamp,
            'recipient_email' => $recipientEmail,
        ]);

        $textLines = [
            sprintf('Der SMTP-Verbindungstest von "%s" war erfolgreich.', $appName),
            sprintf('Empfänger: %s', $recipientEmail),
            sprintf('Zeitpunkt: %s', $timestamp->toPlainText()),
        ];

        return new RenderedEmail(
            htmlBody: $html,
            textBody: implode("\n", $textLines),
            embeddedImages: $this->resolveEmbeddedImages($usedIcons),
        );
    }

    /**
     * @return array{
     *     label: string,
     *     icon: string,
     *     accent: string,
     *     text: string,
     *     bg: string,
     *     border: string,
     *     dark_text: string,
     *     dark_bg: string,
     *     dark_border: string
     * }
     */
    private function resolveBadgeStyle(
        NotificationEventType $eventType,
        bool $isSecurityAlert,
        ?string $labelOverride = null,
    ): array {
        if ($isSecurityAlert) {
            return [
                'label' => $labelOverride ?? 'Sicherheitsmeldung (CVE)',
                'icon' => 'status-shield',
                'accent' => '#dc2626',
                'text' => '#b91c1c',
                'bg' => '#fee2e2',
                'border' => '#fca5a5',
                'dark_text' => '#f87171',
                'dark_bg' => '#3b1518',
                'dark_border' => '#7f1d1d',
            ];
        }

        return match ($eventType) {
            NotificationEventType::Down => [
                'label' => $labelOverride ?? 'Ausfall (DOWN)',
                'icon' => 'status-down',
                'accent' => '#dc2626',
                'text' => '#b91c1c',
                'bg' => '#fee2e2',
                'border' => '#fca5a5',
                'dark_text' => '#f87171',
                'dark_bg' => '#3b1518',
                'dark_border' => '#7f1d1d',
            ],
            NotificationEventType::Warning => [
                'label' => $labelOverride ?? 'Warnung (WARNING)',
                'icon' => 'status-warning',
                'accent' => '#d97706',
                'text' => '#b45309',
                'bg' => '#fef3c7',
                'border' => '#fcd34d',
                'dark_text' => '#fbbf24',
                'dark_bg' => '#3b290d',
                'dark_border' => '#78350f',
            ],
            NotificationEventType::Up => [
                'label' => $labelOverride ?? 'Wiederhergestellt (UP)',
                'icon' => 'status-up',
                'accent' => '#16a34a',
                'text' => '#15803d',
                'bg' => '#dcfce7',
                'border' => '#86efac',
                'dark_text' => '#4ade80',
                'dark_bg' => '#102e1f',
                'dark_border' => '#166534',
            ],
            NotificationEventType::Reminder => [
                'label' => $labelOverride ?? 'Erinnerung (REMINDER)',
                'icon' => 'status-reminder',
                'accent' => '#ea580c',
                'text' => '#c2410c',
                'bg' => '#ffedd5',
                'border' => '#fdba74',
                'dark_text' => '#fb923c',
                'dark_bg' => '#3b1f0d',
                'dark_border' => '#9a3412',
            ],
            NotificationEventType::Digest => [
                'label' => $labelOverride ?? 'Tagesbericht',
                'icon' => 'status-info',
                'accent' => '#0f766e',
                'text' => '#1d4ed8',
                'bg' => '#dbeafe',
                'border' => '#93c5fd',
                'dark_text' => '#60a5fa',
                'dark_bg' => '#152542',
                'dark_border' => '#1e40af',
            ],
            NotificationEventType::Test => [
                'label' => $labelOverride ?? 'Testbenachrichtigung',
                'icon' => 'status-info',
                'accent' => '#0f766e',
                'text' => '#1d4ed8',
                'bg' => '#dbeafe',
                'border' => '#93c5fd',
                'dark_text' => '#60a5fa',
                'dark_bg' => '#152542',
                'dark_border' => '#1e40af',
            ],
        };
    }

    /**
     * @param list<string> $iconNames
     * @return array<string, string>
     */
    private function resolveEmbeddedImages(array $iconNames): array
    {
        $embedded = [];
        $baseDir = rtrim($this->iconsDir, '/\\');

        foreach (array_unique($iconNames) as $cid) {
            if (!isset(self::ICON_FILES[$cid])) {
                continue;
            }
            $fullPath = $baseDir . DIRECTORY_SEPARATOR . self::ICON_FILES[$cid];
            if (is_file($fullPath) && is_readable($fullPath)) {
                $embedded[$cid] = $fullPath;
            }
        }

        return $embedded;
    }

    private function buildDigestPlainText(DailyDigestMailData $data): string
    {
        $lines = [
            sprintf('%s – Täglicher Statusbericht (%s)', $data->appName, $data->timestamp->toPlainText()),
            str_repeat('=', 60),
            '',
            sprintf(
                'Gesamtübersicht (%d Geräte): %d OK | %d Warnung | %d Ausfall | %d Pausiert | %d Neu',
                $data->totalDevices,
                $data->counts['up'],
                $data->counts['warning'],
                $data->counts['down'],
                $data->counts['paused'],
                $data->counts['new'],
            ),
        ];

        if ($data->problemDevices !== []) {
            $lines[] = '';
            $lines[] = 'Aktuelle Störungen & Warnungen:';
            foreach ($data->problemDevices as $problem) {
                $placementSuffix = $problem['placement'] !== null && trim($problem['placement']) !== ''
                    ? sprintf(' (%s)', $problem['placement'])
                    : '';
                $pingText = $problem['last_ping_utc'] !== null
                    ? sprintf('%s / %s', $problem['last_ping_local'], $problem['last_ping_utc'])
                    : $problem['last_ping_local'];
                $lines[] = sprintf(
                    '  - [%s] %s / %s%s (letzter Ping: %s)',
                    strtoupper($problem['status']),
                    $problem['location_name'],
                    $problem['device_name'],
                    $placementSuffix,
                    $pingText,
                );
            }
        } else {
            $lines[] = '';
            $lines[] = 'Keine aktiven Störungen oder Warnungen.';
        }

        if ($data->locations !== []) {
            $lines[] = '';
            $lines[] = 'Standorte:';
            foreach ($data->locations as $loc) {
                $lines[] = sprintf(
                    '  - %s: %d OK, %d Warnung, %d Ausfall, %d Pausiert',
                    $loc['name'],
                    $loc['up'],
                    $loc['warning'],
                    $loc['down'],
                    $loc['paused'],
                );
            }
        }

        if ($data->adminUpdateSection !== null && trim($data->adminUpdateSection) !== '') {
            $lines[] = '';
            $lines[] = 'System- & Komponenten-Updates (Admin):';
            $lines[] = trim($data->adminUpdateSection);
        }

        return implode("\n", $lines) . "\n";
    }

    /**
     * @param array<string, scalar|null> $context
     */
    private function stringFromContext(array $context, string $key): ?string
    {
        if (!array_key_exists($key, $context) || $context[$key] === null) {
            return null;
        }
        $val = trim((string) $context[$key]);

        return $val !== '' ? $val : null;
    }

    private function stripLeadingTag(string $title): string
    {
        $stripped = preg_replace('/^(?:\[[^\]]+\]\s*)+/', '', trim($title));

        return is_string($stripped) && trim($stripped) !== '' ? trim($stripped) : trim($title);
    }

    /**
     * @return list<string>
     */
    private function splitPlainLines(string $body): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", trim($body));
        if ($normalized === '') {
            return [];
        }

        return explode("\n", $normalized);
    }

    private function translateDeviceStatus(string $status): string
    {
        return match (strtolower(trim($status))) {
            'up' => 'OK (UP)',
            'down' => 'Ausfall (DOWN)',
            'warning' => 'Warnung (WARNING)',
            'started' => 'Gestartet (STARTED)',
            'paused' => 'Pausiert (PAUSED)',
            'new' => 'Neu (NEW)',
            default => strtoupper(trim($status)),
        };
    }
}
