<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Schedule\ScheduleService;
use App\Application\Service\Schedule\ScheduleValidationException;
use App\Domain\Entity\User;
use App\Http\Middleware\SessionMiddleware;
use DateTimeZone;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Authentifizierter Hilfs-Controller für Cron-Cheatsheet & Live-Vorschau im Web-UI (T3.2 / T6.4).
 */
final readonly class ScheduleController
{
    public function __construct(
        private ScheduleService $scheduleService,
        private AuthorizationService $authorizationService,
    ) {
    }

    public function cheatsheet(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        return $this->json($response, 200, [
            'cheatsheet' => $this->scheduleService->getCronCheatsheet(),
        ]);
    }

    public function previewCron(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $raw = $request->getParsedBody();
        /** @var array<string, mixed> $body */
        $body = is_array($raw) ? $raw : [];
        $input = $this->authorizationService->filterAllowedInputFields($body, ['expression', 'timezone', 'count']);

        $expression = is_string($input['expression'] ?? null) ? $input['expression'] : '';
        $timezone = is_string($input['timezone'] ?? null) && trim($input['timezone']) !== ''
            ? $input['timezone']
            : ScheduleService::DEFAULT_TIMEZONE;
        $count = is_numeric($input['count'] ?? null) ? (int) $input['count'] : 5;

        try {
            $normalized = $this->scheduleService->validateCronExpression($expression, $timezone);
            $cleanTz = $this->scheduleService->validateTimezone($timezone);
            $description = $this->scheduleService->describeCronGerman($normalized, $cleanTz);
            $runsUtc = $this->scheduleService->getUpcomingCronRuns($normalized, $cleanTz, $count);
        } catch (ScheduleValidationException $exception) {
            return $this->json($response, 422, [
                'error' => 'Ungültiger Cron-Ausdruck.',
                'errors' => $exception->getErrors(),
            ]);
        }

        $localTz = new DateTimeZone($cleanTz);
        $upcoming = [];
        foreach ($runsUtc as $runUtc) {
            $upcoming[] = [
                'utc' => $runUtc->format('Y-m-d\TH:i:s\Z'),
                'local' => $runUtc->setTimezone($localTz)->format('Y-m-d\TH:i:sP'),
            ];
        }

        return $this->json($response, 200, [
            'expression' => $normalized,
            'timezone' => $cleanTz,
            'description_de' => $description,
            'upcoming_runs' => $upcoming,
        ]);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
