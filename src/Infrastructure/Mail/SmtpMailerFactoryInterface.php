<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use Symfony\Component\Mailer\Transport\TransportInterface;

/**
 * Factory-Abstraktion für Symfony-Mailer-SMTP-Transporte (erlaubt deterministische Mock-Tests).
 */
interface SmtpMailerFactoryInterface
{
    public function createTransport(SmtpConfig $config): TransportInterface;
}
