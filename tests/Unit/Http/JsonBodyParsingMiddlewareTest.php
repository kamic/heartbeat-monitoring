<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use App\Http\Middleware\JsonBodyParsingMiddleware;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use Slim\Psr7\Factory\StreamFactory;

final class JsonBodyParsingMiddlewareTest extends TestCase
{
    private ServerRequestFactory $requestFactory;
    private ResponseFactory $responseFactory;
    private StreamFactory $streamFactory;

    protected function setUp(): void
    {
        $this->requestFactory = new ServerRequestFactory();
        $this->responseFactory = new ResponseFactory();
        $this->streamFactory = new StreamFactory();
    }

    public function testParsesValidJsonObjectWithCharsetHeader(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);
        $capturedBody = null;

        $handler = $this->createCapturingHandler($capturedBody);
        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withBody($this->streamFactory->createStream('{"location_id": 7, "name": "Büro NAS"}'));

        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['location_id' => 7, 'name' => 'Büro NAS'], $capturedBody);
    }

    public function testIgnoresNonJsonContentTypesIncludingXml(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);

        foreach (['application/x-www-form-urlencoded', 'application/xml', 'text/plain', ''] as $contentType) {
            $capturedBody = 'sentinel';
            $handler = $this->createCapturingHandler($capturedBody);
            $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
                ->withBody($this->streamFactory->createStream('{"location_id": 1}'));

            if ($contentType !== '') {
                $request = $request->withHeader('Content-Type', $contentType);
            }

            $response = $middleware->process($request, $handler);

            self::assertSame(200, $response->getStatusCode());
            self::assertNull($capturedBody);
        }
    }

    public function testIgnoresXmlEntityExpansionPayloadsWithoutParsing(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);
        $xmlBomb = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>';

        foreach (['application/xml', 'text/xml', 'application/xml; charset=UTF-8'] as $contentType) {
            $capturedBody = 'sentinel';
            $handler = $this->createCapturingHandler($capturedBody);
            $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
                ->withHeader('Content-Type', $contentType)
                ->withBody($this->streamFactory->createStream($xmlBomb));

            $response = $middleware->process($request, $handler);

            self::assertSame(200, $response->getStatusCode());
            self::assertNull($capturedBody);
        }
    }

    public function testPreservesExistingParsedBody(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);
        $capturedBody = null;
        $handler = $this->createCapturingHandler($capturedBody);

        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json')
            ->withParsedBody(['location_id' => 99])
            ->withBody($this->streamFactory->createStream('{"location_id": 1}'));

        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['location_id' => 99], $capturedBody);
    }

    public function testAllowsEmptyJsonBodyThrough(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);
        $capturedBody = 'sentinel';
        $handler = $this->createCapturingHandler($capturedBody);

        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->streamFactory->createStream('   '));

        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertNull($capturedBody);
    }

    public function testRejectsInvalidJsonSyntaxWith400(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);
        $capturedBody = 'sentinel';
        $handler = $this->createCapturingHandler($capturedBody);

        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->streamFactory->createStream('{"location_id": }'));

        $response = $middleware->process($request, $handler);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('sentinel', $capturedBody);
    }

    public function testRejectsJsonArrayListOrScalarWith400(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory);

        foreach (['[1, 2, 3]', '"hello"', '123', 'true'] as $payload) {
            $capturedBody = 'sentinel';
            $handler = $this->createCapturingHandler($capturedBody);

            $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
                ->withHeader('Content-Type', 'application/json')
                ->withBody($this->streamFactory->createStream($payload));

            $response = $middleware->process($request, $handler);

            self::assertSame(400, $response->getStatusCode(), 'Payload should be rejected: ' . $payload);
            self::assertSame('sentinel', $capturedBody);
        }
    }

    public function testRejectsExcessiveNestingDepthWith400(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory, maxBytes: 65_536, maxDepth: 4);
        $capturedBody = 'sentinel';
        $handler = $this->createCapturingHandler($capturedBody);

        $deepJson = '{"a":{"b":{"c":{"d":{"e":1}}}}}';
        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->streamFactory->createStream($deepJson));

        $response = $middleware->process($request, $handler);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('sentinel', $capturedBody);
    }

    public function testRejectsPayloadExceedingMaxBytesWith413(): void
    {
        $middleware = new JsonBodyParsingMiddleware($this->responseFactory, maxBytes: 128);
        $capturedBody = 'sentinel';
        $handler = $this->createCapturingHandler($capturedBody);

        $oversized = json_encode(['name' => str_repeat('a', 200)], JSON_THROW_ON_ERROR);
        $request = $this->requestFactory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug')
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->streamFactory->createStream($oversized));

        $response = $middleware->process($request, $handler);

        self::assertSame(413, $response->getStatusCode());
        self::assertSame('sentinel', $capturedBody);
    }

    private function createCapturingHandler(mixed &$capturedBody): RequestHandlerInterface
    {
        $responseFactory = $this->responseFactory;

        return new class ($responseFactory, $capturedBody) implements RequestHandlerInterface {
            public function __construct(
                private readonly ResponseFactory $responseFactory,
                private mixed &$capturedBody,
            ) {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->capturedBody = $request->getParsedBody();

                return $this->responseFactory->createResponse(200);
            }
        };
    }
}
