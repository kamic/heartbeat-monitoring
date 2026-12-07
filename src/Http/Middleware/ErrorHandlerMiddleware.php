<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Application\Security\AuthorizationException;
use App\Http\HostPolicy;
use App\Http\HostZone;
use App\Infrastructure\Logging\LogSanitizer;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Slim\Exception\HttpBadRequestException;
use Slim\Exception\HttpException;
use Slim\Exception\HttpForbiddenException;
use Slim\Exception\HttpMethodNotAllowedException;
use Slim\Exception\HttpNotFoundException;
use Slim\Exception\HttpTooManyRequestsException;
use Slim\Exception\HttpUnauthorizedException;
use Throwable;

/**
 * Globaler Fail-Closed-Fehlerhandler für alle HTTP-Anfragen (ASVS 5.0.0 V13.4.2, V16.3.4, V16.5.1–V16.5.3).
 *
 * - Fängt sämtliche Ausnahmen deterministisch ab (Fail-Closed: kein unkontrolliertes Durchreichen)
 * - Gibt Clients ausschließlich generische Fehlermeldungen zurück (niemals Stacktraces, Dateipfade,
 *   SQL-Abfragen, Exception-Klassen oder Secrets)
 * - Protokolliert unerwartete Fehler & Sicherheits-HTTP-Fehler (401/403/429) mit UTC-Zeitstempel,
 *   Korrelations-ID, Secret-Masking (`V16.2.5`) und Log-Injection-Schutz (`V16.4.1`)
 * - Degradiert kontrolliert, falls selbst der Logger ausfällt (`V16.5.2`)
 */
final readonly class ErrorHandlerMiddleware implements MiddlewareInterface
{
    public function __construct(
        private HostPolicy $hostPolicy,
        private ResponseFactoryInterface $responseFactory,
        private LoggerInterface $logger,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            return $handler->handle($request);
        } catch (Throwable $exception) {
            return $this->handleException($request, $exception);
        }
    }

    private function handleException(ServerRequestInterface $request, Throwable $exception): ResponseInterface
    {
        [$statusCode, $publicMessage, $extraHeaders] = $this->classifyException($exception);
        $errorId = $this->generateErrorId();

        $this->logExceptionSafely($request, $exception, $statusCode, $errorId);

        $wantsJson = $this->shouldReturnJson($request);

        if ($wantsJson) {
            $payload = json_encode([
                'error' => $publicMessage,
                'status' => $statusCode,
                'error_id' => $errorId,
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

            $response = $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Content-Type', 'application/json; charset=UTF-8');
            $response->getBody()->write($payload !== false ? $payload : '{"error":"Interner Fehler.","status":500}');
        } elseif ($this->wantsPlainText($request)) {
            $response = $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
            $response->getBody()->write(sprintf('%s (Referenz: %s)', $publicMessage, $errorId));
        } else {
            $escapedTitle = htmlspecialchars((string) $statusCode, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            $escapedMessage = htmlspecialchars($publicMessage, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            $escapedId = htmlspecialchars($errorId, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

            $html = sprintf(
                '<!DOCTYPE html><html lang="de"><head><meta charset="UTF-8"><title>Fehler %s</title></head>'
                . '<body><main><h1>Fehler %s</h1><p>%s</p><p><small>Referenz-ID: %s</small></p></main></body></html>',
                $escapedTitle,
                $escapedTitle,
                $escapedMessage,
                $escapedId,
            );

            $response = $this->responseFactory
                ->createResponse($statusCode)
                ->withHeader('Content-Type', 'text/html; charset=UTF-8');
            $response->getBody()->write($html);
        }

        foreach ($extraHeaders as $headerName => $headerValue) {
            $response = $response->withHeader($headerName, $headerValue);
        }

        return $response;
    }

    /**
     * Ordnet eine Ausnahme einem HTTP-Statuscode und einer strikt generischen Meldung zu.
     *
     * @return array{0: int, 1: string, 2: array<string, string>}
     */
    private function classifyException(Throwable $exception): array
    {
        if ($exception instanceof HttpNotFoundException) {
            return [404, 'Die angeforderte Ressource wurde nicht gefunden.', []];
        }

        if ($exception instanceof HttpMethodNotAllowedException) {
            $allowed = implode(', ', $exception->getAllowedMethods());
            $headers = $allowed !== '' ? ['Allow' => $allowed] : [];

            return [405, 'Die verwendete HTTP-Methode ist nicht zulässig.', $headers];
        }

        if ($exception instanceof HttpBadRequestException) {
            return [400, 'Die Anfrage konnte nicht verarbeitet werden.', []];
        }

        if ($exception instanceof HttpUnauthorizedException) {
            return [401, 'Authentifizierung erforderlich.', []];
        }

        if ($exception instanceof AuthorizationException || $exception instanceof HttpForbiddenException) {
            return [403, 'Zugriff verweigert.', []];
        }

        if ($exception instanceof HttpTooManyRequestsException) {
            return [429, 'Zu viele Anfragen. Bitte später erneut versuchen.', []];
        }

        if ($exception instanceof HttpException) {
            $code = $exception->getCode();
            $normalizedCode = ($code >= 400 && $code <= 599) ? $code : 500;
            $message = $normalizedCode >= 500
                ? 'Ein interner Fehler ist aufgetreten.'
                : 'Die Anfrage konnte nicht verarbeitet werden.';

            return [$normalizedCode, $message, []];
        }

        return [500, 'Ein interner Fehler ist aufgetreten.', []];
    }

    private function logExceptionSafely(
        ServerRequestInterface $request,
        Throwable $exception,
        int $statusCode,
        string $errorId,
    ): void {
        try {
            $utcNow = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s\Z');
            $context = [
                'occurred_at_utc' => $utcNow,
                'error_id' => $errorId,
                'status_code' => $statusCode,
                'method' => LogSanitizer::sanitizeString($request->getMethod(), 16),
                'path' => LogSanitizer::sanitizeString($request->getUri()->getPath(), 255),
                'exception_class' => $exception::class,
                'exception_message' => LogSanitizer::sanitizeString($exception->getMessage(), 500),
            ];

            if ($statusCode >= 500) {
                $this->logger->error('http.unhandled_exception', $context);
            } elseif (in_array($statusCode, [401, 403, 429], true)) {
                $this->logger->warning('http.security_error', $context);
            } else {
                $this->logger->info('http.client_error', $context);
            }
        } catch (Throwable) {
            // ASVS V16.5.2 / V16.5.3: Auch bei Logger-Ausfall Fail-Closed ohne Absturz fortfahren.
        }
    }

    private function shouldReturnJson(ServerRequestInterface $request): bool
    {
        if ($this->hostPolicy->resolveZone($request) === HostZone::Ping) {
            return true;
        }

        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function wantsPlainText(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'text/plain') && !str_contains($accept, 'text/html');
    }

    private function generateErrorId(): string
    {
        try {
            return bin2hex(random_bytes(8));
        } catch (Throwable) {
            return '0000000000000000';
        }
    }
}
