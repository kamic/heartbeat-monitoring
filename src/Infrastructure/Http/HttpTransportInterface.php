<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

/**
 * Schnittstelle für den physischen HTTP-Transport (Produktion: cURL, Tests: Mock).
 */
interface HttpTransportInterface
{
    public function send(HttpTransportRequest $request): HttpResponse;
}
