<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
use Symfony\Component\Mailer\Transport\Smtp\Stream\SocketStream;
use Symfony\Component\Mailer\Transport\TransportInterface;

/**
 * Erzeugt gehärtete Symfony-`EsmtpTransport`-Instanzen mit verpflichtendem TLS >= 1.2
 * und strikter Zertifikatsprüfung (OWASP ASVS 5.0.0 V12.3.1, V12.3.2, V15.2.2).
 */
final readonly class SymfonySmtpMailerFactory implements SmtpMailerFactoryInterface
{
    public function createTransport(SmtpConfig $config): TransportInterface
    {
        $useImplicitTls = $config->encryption === SmtpConfig::ENCRYPTION_SSL;

        $transport = new EsmtpTransport(
            host: $config->host,
            port: $config->port,
            tls: $useImplicitTls,
        );

        // ASVS V12.3.1: Bei STARTTLS (`tls`) niemals still auf Klartext zurückfallen!
        $transport->setAutoTls(true);
        $transport->setRequireTls(true);

        if ($config->username !== null) {
            $transport->setUsername($config->username);
        }
        if ($config->password !== null) {
            $transport->setPassword($config->password);
        }

        // ASVS V12.3.2: TLS >= 1.2 & strikte Peer-/Hostname-Zertifikatsprüfung erzwingen
        $stream = $transport->getStream();
        if ($stream instanceof SocketStream) {
            $stream->setTimeout((float) $config->timeoutSeconds);
            $stream->setStreamOptions([
                'ssl' => [
                    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
                    'verify_peer' => true,
                    'verify_peer_name' => true,
                    'allow_self_signed' => false,
                    'peer_name' => $config->host,
                    'disable_compression' => true,
                ],
            ]);
        }

        return $transport;
    }
}
