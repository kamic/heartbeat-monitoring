<?php

declare(strict_types=1);

namespace App\Tests\Smoke;

use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\SafeHttpClientInterface;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Slim\Psr7\Factory\ServerRequestFactory;
use Twig\Environment as TwigEnvironment;

/**
 * Deterministische Smoke-Tests für das Anwendungs-Grundgerüst (T0.2).
 */
final class AppBootstrapTest extends TestCase
{
    private const string VALID_MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    public function testBootstrapConfigRejectsDebugInProduction(): void
    {
        $this->expectException(InvalidArgumentException::class);

        BootstrapConfig::fromArray([
            'environment' => 'production',
            'debug' => true,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
            ],
        ]);
    }

    public function testBootstrapConfigRejectsInvalidMasterKey(): void
    {
        $this->expectException(InvalidArgumentException::class);

        BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => 'zu-kurz',
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
            ],
        ]);
    }

    public function testApplicationBootsContainerAndHandlesUnknownRouteSafely(): void
    {
        $config = BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => self::VALID_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => true,
                'require_https' => false,
            ],
        ]);

        self::assertSame(32, strlen($config->getMasterKeyBytes()));
        self::assertFalse($config->isProduction());

        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        self::assertInstanceOf(LoggerInterface::class, $container->get(LoggerInterface::class));
        self::assertInstanceOf(CryptoService::class, $container->get(CryptoService::class));
        self::assertInstanceOf(TokenGenerator::class, $container->get(TokenGenerator::class));
        self::assertInstanceOf(PasswordService::class, $container->get(PasswordService::class));
        self::assertInstanceOf(SafeHttpClientInterface::class, $container->get(SafeHttpClientInterface::class));
        $twig = $container->get(TwigEnvironment::class);
        self::assertInstanceOf(TwigEnvironment::class, $twig);

        // Unbekannte Route muss deterministisch 404 liefern und darf keine Stacktraces preisgeben (ASVS V16.5.1).
        $request = (new ServerRequestFactory())->createServerRequest('GET', 'https://ops.example.test/nicht-vorhanden');
        $response = $app->handle($request);

        self::assertSame(404, $response->getStatusCode());
        $body = (string) $response->getBody();
        self::assertStringNotContainsString('Stack trace', $body);
        self::assertStringNotContainsString(__FILE__, $body);
    }
}
