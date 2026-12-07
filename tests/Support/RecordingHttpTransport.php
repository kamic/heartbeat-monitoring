<?php

declare(strict_types=1);

namespace App\Tests\Support;

use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\HttpTransportInterface;
use App\Infrastructure\Http\HttpTransportRequest;

/**
 * Deterministischer Mock-Transport für Outbound-HTTP- & Adapter-Tests.
 */
final class RecordingHttpTransport implements HttpTransportInterface
{
    /** @var list<HttpTransportRequest> */
    private array $requests = [];

    public function __construct(
        private readonly HttpResponse $response = new HttpResponse(200, '{"ok":true}', ['content-type' => 'application/json']),
    ) {
    }

    public function send(HttpTransportRequest $request): HttpResponse
    {
        $this->requests[] = $request;

        return $this->response;
    }

    public function getCallCount(): int
    {
        return count($this->requests);
    }

    public function getLastRequest(): ?HttpTransportRequest
    {
        if ($this->requests === []) {
            return null;
        }

        return $this->requests[count($this->requests) - 1];
    }
}
