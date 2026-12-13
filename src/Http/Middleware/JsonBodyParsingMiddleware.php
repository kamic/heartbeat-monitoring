<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use JsonException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Gehärtete JSON-Body-Parsing-Middleware ausschließlich für die UI-Routengruppe (B-009).
 *
 * Sicherheitsvorgaben (OWASP ASVS 5.0.0 Level 2):
 * - V1.5.2 / V5.2.1: Parst ausschließlich `application/json` (kein XML-Parser / kein XXE-Risiko).
 * - V5.1.1: Begrenztes, inkrementelles Lesen des Request-Streams (`DEFAULT_MAX_BYTES = 64 KiB`,
 *   HTTP 413 bei Überschreitung) sowie strikte JSON-Tiefenbegrenzung (`DEFAULT_MAX_DEPTH = 16`).
 * - Erzwingt Top-Level-JSON-Objekte (assoziative Arrays); ungültiges JSON, Listen oder Skalare
 *   werden fail-closed mit HTTP 400 abgelehnt.
 * - Läuft bewusst nur in der UI-Routengruppe (`config/routes.php`), sodass die spezialisierten
 *   Ping-/Webhook-Adapter auf der Ping-Subdomain unberührt bleiben.
 */
final readonly class JsonBodyParsingMiddleware implements MiddlewareInterface
{
    public const int DEFAULT_MAX_BYTES = 65_536;
    public const int DEFAULT_MAX_DEPTH = 16;
    private const int READ_CHUNK_BYTES = 8_192;

    /** @var positive-int */
    private int $maxBytes;

    /** @var positive-int */
    private int $maxDepth;

    public function __construct(
        private ResponseFactoryInterface $responseFactory,
        int $maxBytes = self::DEFAULT_MAX_BYTES,
        int $maxDepth = self::DEFAULT_MAX_DEPTH,
    ) {
        $this->maxBytes = $maxBytes > 0 ? $maxBytes : self::DEFAULT_MAX_BYTES;
        $this->maxDepth = $maxDepth > 0 ? $maxDepth : self::DEFAULT_MAX_DEPTH;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (!$this->isJsonContentType($request->getHeaderLine('Content-Type'))) {
            return $handler->handle($request);
        }

        // Bestehendes Parsed-Body-Array (z. B. aus Tests mit `withParsedBody()`) unverändert respektieren
        $existing = $request->getParsedBody();
        if (is_array($existing) && $existing !== []) {
            return $handler->handle($request);
        }

        $read = $this->readBoundedBody($request->getBody());
        if ($read['exceeded']) {
            return $this->jsonError(413, 'JSON-Anfrage überschreitet das zulässige Größenlimit.');
        }

        $trimmed = trim($read['body']);
        if ($trimmed === '') {
            return $handler->handle($request);
        }

        try {
            $decoded = json_decode($trimmed, true, $this->maxDepth, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->jsonError(400, 'Ungültiges JSON-Format im Anfragekörper.');
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            return $this->jsonError(400, 'Der JSON-Anfragekörper muss ein JSON-Objekt sein.');
        }

        return $handler->handle($request->withParsedBody($decoded));
    }

    private function isJsonContentType(string $headerValue): bool
    {
        if ($headerValue === '') {
            return false;
        }

        $mediaType = strtolower(trim(explode(';', $headerValue, 2)[0]));

        return $mediaType === 'application/json';
    }

    /**
     * @return array{body: string, exceeded: bool}
     */
    private function readBoundedBody(StreamInterface $stream): array
    {
        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $buffer = '';
        $limit = $this->maxBytes;

        while (!$stream->eof()) {
            $remaining = ($limit + 1) - strlen($buffer);
            if ($remaining <= 0) {
                break;
            }

            $chunk = $stream->read(min(self::READ_CHUNK_BYTES, $remaining));
            if ($chunk === '') {
                break;
            }

            $buffer .= $chunk;
            if (strlen($buffer) > $limit) {
                return ['body' => '', 'exceeded' => true];
            }
        }

        return ['body' => $buffer, 'exceeded' => false];
    }

    private function jsonError(int $statusCode, string $message): ResponseInterface
    {
        $payload = json_encode(
            [
                'error' => $message,
                'status' => $statusCode,
            ],
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES,
        );

        $response = $this->responseFactory
            ->createResponse($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($payload !== false ? $payload : '{}');

        return $response;
    }
}
