<?php

declare(strict_types=1);

namespace App\Application\Service\Filter;

use App\Domain\Entity\Device;
use App\Domain\Enum\PingSignalType;

/**
 * Wertet eingehende HTTP-, Webhook- und E-Mail-Pings gegen gerätespezifische Filter-Regeln aus (T3.4).
 *
 * Verhalten analog `healthchecks.io`:
 * 1. `only_post`: Bei HTTP-Requests (`httpMethod !== null`) wird alles außer `POST` als `ignored` verworfen.
 * 2. `allowed_senders`: Bei E-Mail-Pings (`isEmail === true` oder gesetzter `senderEmail`) muss die
 *    Absenderadresse exakt einer erlaubten E-Mail oder exakten `@domain.tld` entsprechen (case-insensitive).
 * 3. Explizite Nicht-Default-Signale (`ignored`, `log`, `fail`, `start`) bleiben nach bestandener
 *    Methoden-/Absenderprüfung unverändert erhalten.
 * 4. Keyword-Auswertung (nur wenn mindestens eine Keyword-Regel aktiv ist):
 *    - strikt **case-sensitive** und als reine Teilzeichenketten-Prüfung (`str_contains`, kein Regex -> ASVS V1.2.9)
 *    - strikte Prioritätsreihenfolge: **Fail → Success → Start** (jeweils über Subject & Body)
 *    - greift keines der konfigurierten Keywords, wird das Signal zu `PingSignalType::Ignored`.
 */
final readonly class PingFilterService
{
    /**
     * Sicherheitslimit für das Durchsuchen von Subject/Body (100 KiB analog healthchecks.io, ASVS V2.3.2).
     */
    public const int MAX_SCAN_BYTES = 102400;

    public function parseRules(?string $filterRulesJson): PingFilterRules
    {
        return PingFilterRules::fromJson($filterRulesJson);
    }

    public function evaluateForDevice(Device $device, PingFilterContext $context): PingFilterResult
    {
        return $this->evaluate($this->parseRules($device->getFilterRulesJson()), $context);
    }

    public function evaluate(PingFilterRules $rules, PingFilterContext $context): PingFilterResult
    {
        // 1. Only-POST-Prüfung für HTTP-Requests (gilt auch vor expliziten Signalen wie /log, /start, /fail)
        if ($rules->onlyPost && $context->httpMethod !== null) {
            $method = strtoupper(trim($context->httpMethod));
            if ($method !== 'POST') {
                return new PingFilterResult(
                    signal: PingSignalType::Ignored,
                    reason: PingFilterResult::REASON_ONLY_POST_REQUIRED,
                );
            }
        }

        // 2. E-Mail-Absender-Allowlist (ASVS V2.2.1)
        if ($rules->allowedSenders !== [] && ($context->isEmail || $context->senderEmail !== null)) {
            if (!$this->isSenderAllowed($context->senderEmail, $rules->allowedSenders)) {
                return new PingFilterResult(
                    signal: PingSignalType::Ignored,
                    reason: PingFilterResult::REASON_SENDER_NOT_ALLOWED,
                );
            }
        }

        // 3. Bereits explizit festgelegte Signale (ignored / log / fail / start) nicht durch Keyword-Filter überschreiben
        if ($context->requestedSignal !== PingSignalType::Success) {
            return new PingFilterResult(
                signal: $context->requestedSignal,
                reason: PingFilterResult::REASON_EXPLICIT_SIGNAL,
            );
        }

        // 4. Keine Keyword-Regeln konfiguriert -> Standard-Success durchlassen
        if (!$rules->hasAnyKeywordRules()) {
            return new PingFilterResult(
                signal: PingSignalType::Success,
                reason: PingFilterResult::REASON_PASSED,
            );
        }

        $subject = $this->sliceForScan($context->subject ?? '');
        $body = $this->sliceForScan($context->body ?? '');

        // 5. Strikte Keyword-Priorität: Fail -> Success -> Start (case-sensitive, literal str_contains -> ASVS V1.2.9)
        $failMatch = $this->matchCategory($subject, $body, $rules->subjectKeywordsFail, $rules->bodyKeywordsFail);
        if ($failMatch !== null) {
            return new PingFilterResult(
                signal: PingSignalType::Fail,
                reason: PingFilterResult::REASON_KEYWORD_MATCH,
                matchedField: $failMatch['field'],
                matchedKeyword: $failMatch['keyword'],
            );
        }

        $successMatch = $this->matchCategory($subject, $body, $rules->subjectKeywordsSuccess, $rules->bodyKeywordsSuccess);
        if ($successMatch !== null) {
            return new PingFilterResult(
                signal: PingSignalType::Success,
                reason: PingFilterResult::REASON_KEYWORD_MATCH,
                matchedField: $successMatch['field'],
                matchedKeyword: $successMatch['keyword'],
            );
        }

        $startMatch = $this->matchCategory($subject, $body, $rules->subjectKeywordsStart, $rules->bodyKeywordsStart);
        if ($startMatch !== null) {
            return new PingFilterResult(
                signal: PingSignalType::Start,
                reason: PingFilterResult::REASON_KEYWORD_MATCH,
                matchedField: $startMatch['field'],
                matchedKeyword: $startMatch['keyword'],
            );
        }

        // 6. Keyword-Filter aktiv, aber kein Treffer -> Ignored-Signal (analog healthchecks.io Default)
        return new PingFilterResult(
            signal: PingSignalType::Ignored,
            reason: PingFilterResult::REASON_NO_KEYWORD_MATCHED,
        );
    }

    /**
     * Prüft, ob eine E-Mail-Absenderadresse (nackt oder im Format `"Name <addr@domain>"`)
     * gegen die konfigurierte Allowlist (exakte E-Mail oder `@domain.tld`) zulässig ist.
     *
     * @param list<string> $allowedSenders
     */
    public function isSenderAllowed(?string $rawSender, array $allowedSenders): bool
    {
        if ($allowedSenders === []) {
            return true;
        }

        $normalizedEmail = $this->extractNormalizedEmail($rawSender);
        if ($normalizedEmail === null) {
            return false;
        }

        $atPos = strrpos($normalizedEmail, '@');
        if ($atPos === false) {
            return false;
        }
        $domainSuffix = substr($normalizedEmail, $atPos); // z. B. "@trusted.example"

        foreach ($allowedSenders as $allowed) {
            $cleanAllowed = strtolower(trim($allowed));
            if ($cleanAllowed === '') {
                continue;
            }

            if (str_starts_with($cleanAllowed, '@')) {
                if ($domainSuffix === $cleanAllowed) {
                    return true;
                }
            } elseif ($normalizedEmail === $cleanAllowed) {
                return true;
            }
        }

        return false;
    }

    /**
     * Extrahiert und normalisiert eine E-Mail-Adresse sicher (ohne CRLF/NUL-Injection, ASVS V1.3.11/V2.2.1).
     */
    public function extractNormalizedEmail(?string $rawSender): ?string
    {
        if ($rawSender === null) {
            return null;
        }

        // Zeilenumbrüche oder NUL-Bytes sofort ablehnen
        if (preg_match('/[\r\n\x00]/', $rawSender) === 1) {
            return null;
        }

        $candidate = trim($rawSender);
        if ($candidate === '') {
            return null;
        }

        // RFC-5322-Format `"Anzeigename <user@example.com>"` bzw. `<user@example.com>` sicher extrahieren
        if (str_contains($candidate, '<') || str_contains($candidate, '>')) {
            if (substr_count($candidate, '<') !== 1 || substr_count($candidate, '>') !== 1) {
                return null;
            }
            if (preg_match('/<([^<>]+)>/', $candidate, $matches) !== 1) {
                return null;
            }
            $candidate = trim($matches[1]);
        }

        $normalized = strtolower($candidate);
        if (strlen($normalized) > 254 || filter_var($normalized, FILTER_VALIDATE_EMAIL) === false) {
            return null;
        }

        return $normalized;
    }

    /**
     * @param list<string> $subjectKeywords
     * @param list<string> $bodyKeywords
     *
     * @return array{field: 'subject'|'body', keyword: string}|null
     */
    private function matchCategory(
        string $subject,
        string $body,
        array $subjectKeywords,
        array $bodyKeywords,
    ): ?array {
        foreach ($subjectKeywords as $keyword) {
            if ($keyword !== '' && str_contains($subject, $keyword)) {
                return ['field' => 'subject', 'keyword' => $keyword];
            }
        }

        foreach ($bodyKeywords as $keyword) {
            if ($keyword !== '' && str_contains($body, $keyword)) {
                return ['field' => 'body', 'keyword' => $keyword];
            }
        }

        return null;
    }

    private function sliceForScan(string $content): string
    {
        if (strlen($content) <= self::MAX_SCAN_BYTES) {
            return $content;
        }

        return substr($content, 0, self::MAX_SCAN_BYTES);
    }
}
