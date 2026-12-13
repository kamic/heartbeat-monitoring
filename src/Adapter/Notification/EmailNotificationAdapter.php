<?php

declare(strict_types=1);

namespace App\Adapter\Notification;

use App\Application\Service\SettingsService;
use App\Application\Service\System\SystemTimestampFormatter;
use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Mail\RenderedEmail;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Mail\SystemMailRenderer;
use InvalidArgumentException;
use Symfony\Component\Mailer\Mailer;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Throwable;

/**
 * Benachrichtigungs-Adapter 1 – E-Mail über Symfony Mailer mit TLS-Zwang & Header-Injection-Schutz (T5.2).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.11: Strikte Ablehnung von CRLF/NUL in Empfänger-, Absender- und Betreff-Headern
 * - V12.3.1 / V12.3.2: TLS >= 1.2 + strikte Zertifikatsprüfung ohne Klartext-Fallback über `SmtpConfig` & `SymfonySmtpMailerFactory`
 */
final readonly class EmailNotificationAdapter implements NotificationChannelInterface
{
    /** @var list<string> */
    private const array ALLOWED_CONFIG_KEYS = ['to', 'subject_prefix'];

    public function __construct(
        private SettingsService $settingsService,
        private SmtpMailerFactoryInterface $mailerFactory,
        private ?SystemMailRenderer $mailRenderer = null,
        private ?SystemTimestampFormatter $timestampFormatter = null,
    ) {
    }

    public function getType(): NotificationChannelType
    {
        return NotificationChannelType::Email;
    }

    public function getLabel(): string
    {
        return 'E-Mail (SMTP)';
    }

    public function getDescription(): string
    {
        return 'Versendet TLS-gesicherte Benachrichtigungs-E-Mails über den konfigurierten SMTP-Server (auch als automatischer Fallback nutzbar).';
    }

    public function isFallbackCapable(): bool
    {
        return true;
    }

    public function validateConfig(array $config): array
    {
        $unknownKeys = array_diff(array_keys($config), self::ALLOWED_CONFIG_KEYS);
        if ($unknownKeys !== []) {
            throw new InvalidArgumentException('Unbekannte Konfigurationsfelder für E-Mail-Kanal angegeben.');
        }

        $rawTo = $config['to'] ?? null;
        if (!is_string($rawTo) || preg_match('/[\r\n\x00]/', $rawTo) === 1) {
            throw new InvalidArgumentException('Bitte eine gültige Empfänger-E-Mail-Adresse angeben.');
        }

        $cleanTo = strtolower(trim($rawTo));
        if ($cleanTo === '' || strlen($cleanTo) > 254 || filter_var($cleanTo, FILTER_VALIDATE_EMAIL) === false) {
            throw new InvalidArgumentException('Ungültige Empfänger-E-Mail-Adresse.');
        }

        $normalized = ['to' => $cleanTo];

        if (array_key_exists('subject_prefix', $config) && $config['subject_prefix'] !== null) {
            if (!is_string($config['subject_prefix']) || preg_match('/[\r\n\x00]/', $config['subject_prefix']) === 1) {
                throw new InvalidArgumentException('Das Betreff-Präfix darf keine Zeilenumbrüche oder Steuerzeichen enthalten.');
            }
            $prefix = trim($config['subject_prefix']);
            if ($prefix !== '') {
                if (mb_strlen($prefix, 'UTF-8') > 50) {
                    throw new InvalidArgumentException('Das Betreff-Präfix darf maximal 50 Zeichen lang sein.');
                }
                $normalized['subject_prefix'] = $prefix;
            }
        }

        return $normalized;
    }

    public function send(array $decryptedConfig, NotificationMessage $message): void
    {
        try {
            $validated = $this->validateConfig($decryptedConfig);
        } catch (InvalidArgumentException $exception) {
            throw new NotificationDeliveryException($exception->getMessage(), $exception);
        }

        $prefix = isset($validated['subject_prefix']) && is_string($validated['subject_prefix'])
            ? $validated['subject_prefix'] . ' '
            : '';
        $subject = $this->sanitizeHeaderText($prefix . $message->title);
        $toEmail = is_string($validated['to']) ? $validated['to'] : '';

        $appName = $this->settingsService->get(SettingsService::KEY_APP_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';
        $timestampFormatter = $this->timestampFormatter ?? new SystemTimestampFormatter($this->settingsService);
        $mailRenderer = $this->mailRenderer ?? SystemMailRenderer::createDefault();

        $rendered = $mailRenderer->renderNotification(
            message: $message,
            appName: $appName,
            timestamp: $timestampFormatter->format($message->occurredAt),
        );

        $this->sendHtmlEmail($toEmail, $subject, $rendered);
    }

    /**
     * Sendet eine `multipart/alternative`-E-Mail (HTML + UTF-8-Klartext + Inline-CID-Icons)
     * über den konfigurierten TLS-SMTP-Server (E-010).
     *
     * @throws NotificationDeliveryException
     */
    public function sendHtmlEmail(
        string $toEmail,
        string $subject,
        RenderedEmail $rendered,
        ?SmtpConfig $overrideConfig = null,
    ): void {
        if (preg_match('/[\r\n\x00]/', $toEmail) === 1) {
            throw new NotificationDeliveryException('Empfängeradresse enthält unzulässige Steuerzeichen.');
        }
        $cleanTo = strtolower(trim($toEmail));
        if ($cleanTo === '' || strlen($cleanTo) > 254 || filter_var($cleanTo, FILTER_VALIDATE_EMAIL) === false) {
            throw new NotificationDeliveryException('Ungültige Empfänger-E-Mail-Adresse.');
        }

        $smtpConfig = $overrideConfig ?? $this->loadSmtpConfigFromSettings();
        $safeSubject = $this->sanitizeHeaderText($subject);
        if ($safeSubject === '') {
            $safeSubject = 'Heartbeat Monitoring';
        }
        $safeTextBody = str_replace("\0", '', $rendered->textBody);
        $safeHtmlBody = str_replace("\0", '', $rendered->htmlBody);

        $email = (new Email())
            ->from(new Address($smtpConfig->fromEmail, $smtpConfig->fromName))
            ->to(new Address($cleanTo))
            ->subject($safeSubject)
            ->text($safeTextBody, 'utf-8')
            ->html($safeHtmlBody, 'utf-8');

        foreach ($rendered->embeddedImages as $cidName => $filePath) {
            if (is_file($filePath) && is_readable($filePath)) {
                $email->embedFromPath($filePath, $cidName, 'image/png');
            }
        }

        try {
            $transport = $this->mailerFactory->createTransport($smtpConfig);
            $mailer = new Mailer($transport);
            $mailer->send($email);
        } catch (Throwable $exception) {
            // Niemals SMTP-Passwörter oder interne Stacktraces nach außen leaken (ASVS V16.2.5)
            throw new NotificationDeliveryException(
                'E-Mail-Versand über SMTP fehlgeschlagen.',
                $exception,
            );
        }
    }

    /**
     * Sendet eine reine UTF-8-Klartext-E-Mail über den konfigurierten TLS-SMTP-Server
     * (auch wiederverwendbar durch `DailyDigestService` in T5.4 und SMTP-Test in T6.5).
     *
     * @throws NotificationDeliveryException
     */
    public function sendPlainEmail(string $toEmail, string $subject, string $textBody, ?SmtpConfig $overrideConfig = null): void
    {
        if (preg_match('/[\r\n\x00]/', $toEmail) === 1) {
            throw new NotificationDeliveryException('Empfängeradresse enthält unzulässige Steuerzeichen.');
        }
        $cleanTo = strtolower(trim($toEmail));
        if ($cleanTo === '' || strlen($cleanTo) > 254 || filter_var($cleanTo, FILTER_VALIDATE_EMAIL) === false) {
            throw new NotificationDeliveryException('Ungültige Empfänger-E-Mail-Adresse.');
        }

        $smtpConfig = $overrideConfig ?? $this->loadSmtpConfigFromSettings();
        $safeSubject = $this->sanitizeHeaderText($subject);
        if ($safeSubject === '') {
            $safeSubject = 'Heartbeat Monitoring';
        }
        $safeBody = str_replace("\0", '', $textBody);

        $email = (new Email())
            ->from(new Address($smtpConfig->fromEmail, $smtpConfig->fromName))
            ->to(new Address($cleanTo))
            ->subject($safeSubject)
            ->text($safeBody, 'utf-8');

        try {
            $transport = $this->mailerFactory->createTransport($smtpConfig);
            $mailer = new Mailer($transport);
            $mailer->send($email);
        } catch (Throwable $exception) {
            // Niemals SMTP-Passwörter oder interne Stacktraces nach außen leaken (ASVS V16.2.5)
            throw new NotificationDeliveryException(
                'E-Mail-Versand über SMTP fehlgeschlagen.',
                $exception,
            );
        }
    }

    private function loadSmtpConfigFromSettings(): SmtpConfig
    {
        $host = $this->settingsService->get(SettingsService::KEY_SMTP_HOST) ?? '';
        $fromEmail = $this->settingsService->get(SettingsService::KEY_SMTP_FROM_EMAIL) ?? '';
        if (trim($host) === '' || trim($fromEmail) === '') {
            throw new NotificationDeliveryException('SMTP-Server oder Absenderadresse ist nicht konfiguriert.');
        }

        $port = $this->settingsService->getInt(SettingsService::KEY_SMTP_PORT, SmtpConfig::DEFAULT_PORT);
        $encryption = $this->settingsService->get(SettingsService::KEY_SMTP_ENCRYPTION, SmtpConfig::ENCRYPTION_TLS) ?? SmtpConfig::ENCRYPTION_TLS;
        $username = $this->settingsService->get(SettingsService::KEY_SMTP_USERNAME);
        $password = $this->settingsService->get(SettingsService::KEY_SMTP_PASSWORD);
        $fromName = $this->settingsService->get(SettingsService::KEY_SMTP_FROM_NAME, 'Heartbeat Monitoring') ?? 'Heartbeat Monitoring';

        try {
            return new SmtpConfig(
                host: $host,
                port: $port,
                encryption: $encryption,
                username: $username,
                password: $password,
                fromEmail: $fromEmail,
                fromName: $fromName,
            );
        } catch (InvalidArgumentException $exception) {
            throw new NotificationDeliveryException('Ungültige SMTP-Konfiguration: ' . $exception->getMessage(), $exception);
        }
    }

    private function sanitizeHeaderText(string $value): string
    {
        $cleaned = preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value);

        return is_string($cleaned) ? mb_substr(trim($cleaned), 0, 200, 'UTF-8') : '';
    }
}
