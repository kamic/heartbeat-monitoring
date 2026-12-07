<?php

declare(strict_types=1);

namespace App\Bootstrap;

use App\Config\BootstrapConfig;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Slim\App;
use Slim\Factory\AppFactory as SlimAppFactory;

/**
 * Zentrale Factory für die Slim-4-Anwendung.
 *
 * Wird identisch von `public/index.php` und den automatisierten PHPUnit-Tests
 * genutzt, um deterministisches Verhalten sicherzustellen.
 */
final class ApplicationFactory
{
    /**
     * @return App<ContainerInterface>
     */
    public static function create(BootstrapConfig $config): App
    {
        $container = ContainerFactory::create($config);
        $app = SlimAppFactory::createFromContainer($container);
        $app->addRoutingMiddleware();

        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        // OWASP ASVS V13.4.2 / V16.2.3 / V16.5.1:
        // Fehler gehen ausschließlich an unseren dokumentierten PSR-3-UTC-Logger,
        // und in Produktion werden niemals Details/Stacktraces ausgeliefert.
        $app->addErrorMiddleware(
            displayErrorDetails: $config->debug,
            logErrors: true,
            logErrorDetails: true,
            logger: $logger,
        );

        return $app;
    }
}
