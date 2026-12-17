<?php

declare(strict_types=1);

namespace App\Infrastructure\Http;

use CurlHandle;

/**
 * Gehärteter PHP-cURL-Transport für alle ausgehenden HTTPS-Verbindungen.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.3.6: DNS-Rebinding-Schutz über `CURLOPT_RESOLVE` (Pinning auf vorab geprüfte IP)
 * - V12.3.1: Ausschließlich HTTPS + mindestens TLS 1.2 (`CURL_SSLVERSION_TLSv1_2`)
 * - V12.3.2: Strikte TLS-Zertifikats- & Hostname-Prüfung (`VERIFYPEER = true`, `VERIFYHOST = 2`)
 * - V15.3.2: Keine HTTP-Redirects (`FOLLOWLOCATION = false`, `MAXREDIRS = 0`)
 */
final class CurlHttpTransport implements HttpTransportInterface
{
    private const string USER_AGENT = 'HeartbeatMonitoring/1.0 (+https-only)';

    /**
     * Erstellt die gehärtete cURL-Optionsmatrix (auch direkt unit-testbar).
     *
     * @return array<int, mixed>
     */
    public function buildCurlOptions(HttpTransportRequest $request): array
    {
        $headerLines = [];
        $hasUserAgent = false;
        foreach ($request->headers as $name => $value) {
            if (strtolower($name) === 'user-agent') {
                $hasUserAgent = true;
            }
            $headerLines[] = $name . ': ' . $value;
        }

        if (!$hasUserAgent) {
            $headerLines[] = 'User-Agent: ' . self::USER_AGENT;
        }

        $options = [
            CURLOPT_URL => $request->target->url,
            CURLOPT_CUSTOMREQUEST => $request->method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_CONNECTTIMEOUT => $request->connectTimeoutSeconds,
            CURLOPT_TIMEOUT => $request->timeoutSeconds,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FAILONERROR => false,
        ];

        // Nur HTTPS-Protokoll zulassen (kein Fallback auf HTTP/FTP/FILE/GOPHER).
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        } else {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        // DNS-Rebinding-Schutz: Hostname fest auf die bereits validierte öffentliche IP pinnen.
        $hostIsIp = filter_var(trim($request->target->host, '[]'), FILTER_VALIDATE_IP) !== false;
        if (!$hostIsIp) {
            $pinnedIp = str_contains($request->target->pinnedIp, ':')
                ? '[' . $request->target->pinnedIp . ']'
                : $request->target->pinnedIp;
            $options[CURLOPT_RESOLVE] = [
                sprintf('%s:%d:%s', $request->target->host, $request->target->port, $pinnedIp),
            ];
        }

        if ($request->method === 'HEAD') {
            $options[CURLOPT_NOBODY] = true;
        }

        if ($request->body !== null) {
            $options[CURLOPT_POSTFIELDS] = $request->body;
        }

        return $options;
    }

    public function send(HttpTransportRequest $request): HttpResponse
    {
        $handle = curl_init();
        if (!$handle instanceof CurlHandle) {
            throw new SafeHttpException('cURL-Initialisierung fehlgeschlagen.');
        }

        $responseHeaders = [];
        $responseBody = '';
        $maxBytes = $request->maxResponseBytes;
        $bodyExceeded = false;

        $options = $this->buildCurlOptions($request);
        $options[CURLOPT_HEADERFUNCTION] = static function (CurlHandle $ch, string $headerLine) use (&$responseHeaders): int {
            $length = strlen($headerLine);
            $colonPos = strpos($headerLine, ':');
            if ($colonPos !== false) {
                $name = strtolower(trim(substr($headerLine, 0, $colonPos)));
                $value = trim(substr($headerLine, $colonPos + 1));
                if ($name !== '') {
                    $responseHeaders[$name] = $value;
                }
            }

            return $length;
        };

        $options[CURLOPT_WRITEFUNCTION] = static function (CurlHandle $ch, string $chunk) use (&$responseBody, $maxBytes, &$bodyExceeded): int {
            $chunkLen = strlen($chunk);
            if (strlen($responseBody) + $chunkLen > $maxBytes) {
                $bodyExceeded = true;

                return 0;
            }
            $responseBody .= $chunk;

            return $chunkLen;
        };

        curl_setopt_array($handle, $options);
        $executed = curl_exec($handle);

        if ($bodyExceeded) {
            throw new SafeHttpException('Antwortgröße der externen Gegenstelle überschreitet das zulässige Limit.');
        }

        if ($executed === false) {
            $errno = curl_errno($handle);
            $error = curl_error($handle);

            throw new SafeHttpException(sprintf('Ausgehende HTTPS-Anfrage fehlgeschlagen (cURL %d: %s).', $errno, $error));
        }

        $statusCode = curl_getinfo($handle, CURLINFO_HTTP_CODE);

        return new HttpResponse($statusCode, $responseBody, $responseHeaders);
    }
}
