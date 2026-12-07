<?php

declare(strict_types=1);

namespace App\Bootstrap;

use App\Config\BootstrapConfig;
use App\Http\Middleware\HostIsolationMiddleware;
use App\Http\Middleware\SecurityHeadersMiddleware;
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

        // Slim 4 führt Middleware in LIFO-Reihenfolge aus (zuletzt registriert = ganz außen):
        // 1. SecurityHeadersMiddleware (ganz außen: schützt jede Antwort inkl. 404/405/426/301/500)
        // 2. ErrorMiddleware (wandelt Ausnahmen/404 in sichere Fehlerantworten um)
        // 3. HostIsolationMiddleware (trennt UI- vs. Ping-Host, 426 bei Plain-HTTP auf Ping-Host, blockt TRACE)
        // 4. RoutingMiddleware (löst nur zulässige Routen auf)
        $app->addRoutingMiddleware();
        $app->add(HostIsolationMiddleware::class);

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

        $app->add(SecurityHeadersMiddleware::class);

        return $app;
    }
}
