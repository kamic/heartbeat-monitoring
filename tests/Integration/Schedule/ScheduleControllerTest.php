<?php

declare(strict_types=1);

namespace App\Tests\Integration\Schedule;

use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * HTTP-Integrationstests für den Cron-Vorschau- & Cheatsheet-Endpunkt (T3.2 / T6.4).
 */
final class ScheduleControllerTest extends TestCase
{
    public function testCheatsheetAndLivePreviewEndpoints(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($viewer);
        $em->flush();

        $session = $sessionService->createSession($viewer, '127.0.0.1', 'PHPUnit Browser', true, $now);
        $factory = new ServerRequestFactory();

        // Unauthentifiziert -> 401 bei JSON-Accept
        $unauthReq = $factory->createServerRequest('GET', 'https://ops.example.test/schedule/cheatsheet', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json');
        self::assertSame(401, $app->handle($unauthReq)->getStatusCode());

        // GET /schedule/cheatsheet -> 200
        $cheatReq = $factory->createServerRequest('GET', 'https://ops.example.test/schedule/cheatsheet', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $session->rawSessionToken]);
        $cheatRes = $app->handle($cheatReq);
        self::assertSame(200, $cheatRes->getStatusCode());
        /** @var mixed $cheatJson */
        $cheatJson = json_decode((string) $cheatRes->getBody(), true);
        self::assertIsArray($cheatJson);
        self::assertIsArray($cheatJson['cheatsheet']);
        self::assertCount(5, $cheatJson['cheatsheet']['fields']);

        // POST /schedule/preview mit gültigem Cron -> 200 + deutsche Übersetzung + 3 Läufe
        $previewReq = $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $session->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $session->rawSessionToken])
            ->withParsedBody([
                'expression' => '0 3 * * *',
                'timezone' => 'Europe/Vienna',
                'count' => '3',
            ]);
        $previewRes = $app->handle($previewReq);
        self::assertSame(200, $previewRes->getStatusCode());
        /** @var mixed $previewJson */
        $previewJson = json_decode((string) $previewRes->getBody(), true);
        self::assertIsArray($previewJson);
        self::assertSame('Täglich um 03:00 Uhr', $previewJson['description_de']);
        self::assertIsArray($previewJson['upcoming_runs']);
        self::assertCount(3, $previewJson['upcoming_runs']);

        // POST /schedule/preview mit ungültigem Cron -> 422
        $badPreviewReq = $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $session->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $session->rawSessionToken])
            ->withParsedBody([
                'expression' => '99 99 * * *',
                'timezone' => 'Europe/Vienna',
            ]);
        self::assertSame(422, $app->handle($badPreviewReq)->getStatusCode());
    }
}
