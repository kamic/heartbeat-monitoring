<?php

declare(strict_types=1);

namespace App\Bootstrap;

use App\Config\BootstrapConfig;
use App\Http\Middleware\ErrorHandlerMiddleware;
use App\Http\Middleware\HostIsolationMiddleware;
use App\Http\Middleware\SecurityHeadersMiddleware;
use Psr\Container\ContainerInterface;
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
        // Alle DB-Zeitstempel (`DATETIME_IMMUTABLE`) und Timeouts sind strikt UTC (B-006).
        date_default_timezone_set('UTC');

        $container = ContainerFactory::create($config);
        $app = SlimAppFactory::createFromContainer($container);

        $routesFile = $config->rootPath . '/config/routes.php';
        if (is_file($routesFile)) {
            /** @var callable(App<ContainerInterface>): void $registerRoutes */
            $registerRoutes = require $routesFile;
            $registerRoutes($app);
        }

        // Slim 4 führt Middleware in LIFO-Reihenfolge aus (zuletzt registriert = ganz außen):
        // 1. SecurityHeadersMiddleware (ganz außen: schützt jede Antwort inkl. 404/405/426/301/500)
        // 2. ErrorHandlerMiddleware (globaler Fail-Closed-Fehlerhandler ohne Stacktrace-Leak, ASVS V16.5.1–V16.5.3)
        // 3. HostIsolationMiddleware (trennt UI- vs. Ping-Host, 426 bei Plain-HTTP auf Ping-Host, blockt TRACE)
        // 4. RoutingMiddleware (löst nur zulässige Routen auf)
        $app->addRoutingMiddleware();
        $app->add(HostIsolationMiddleware::class);
        $app->add(ErrorHandlerMiddleware::class);
        $app->add(SecurityHeadersMiddleware::class);

        return $app;
    }
}
