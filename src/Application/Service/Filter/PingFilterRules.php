<?php

declare(strict_types=1);

namespace App\Application\Service\Filter;

/**
 * Strukturierte Ping-Filter-Regeln eines Geräts (analog healthchecks.io, T3.4).
 *
 * Alle Keyword-Listen werden case-sensitive als exakte Teilzeichenketten (ohne Regex,
 * ASVS V1.2.9) ausgewertet; `allowedSenders` wird case-insensitive geprüft.
 */
final readonly class PingFilterRules
{
    /**
     * @param list<string> $subjectKeywordsFail
     * @param list<string> $subjectKeywordsSuccess
     * @param list<string> $subjectKeywordsStart
     * @param list<string> $bodyKeywordsFail
     * @param list<string> $bodyKeywordsSuccess
     * @param list<string> $bodyKeywordsStart
     * @param list<string> $allowedSenders
     */
    public function __construct(
        public bool $onlyPost = false,
        public array $subjectKeywordsFail = [],
        public array $subjectKeywordsSuccess = [],
        public array $subjectKeywordsStart = [],
        public array $bodyKeywordsFail = [],
        public array $bodyKeywordsSuccess = [],
        public array $bodyKeywordsStart = [],
        public array $allowedSenders = [],
    ) {
    }

    public static function empty(): self
    {
        return new self();
    }

    /**
     * Parst das in `devices.filter_rules_json` gespeicherte JSON-Objekt sicher in ein DTO.
     */
    public static function fromJson(?string $json): self
    {
        if ($json === null || trim($json) === '') {
            return self::empty();
        }

        /** @var mixed $decoded */
        $decoded = json_decode($json, true);
        if (!is_array($decoded)) {
            return self::empty();
        }

        /** @var array<string, mixed> $data */
        $data = $decoded;

        return self::fromArray($data);
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            onlyPost: isset($data['only_post']) && $data['only_post'] === true,
            subjectKeywordsFail: self::normalizeKeywords($data['subject_keywords_fail'] ?? null),
            subjectKeywordsSuccess: self::normalizeKeywords($data['subject_keywords_success'] ?? null),
            subjectKeywordsStart: self::normalizeKeywords($data['subject_keywords_start'] ?? null),
            bodyKeywordsFail: self::normalizeKeywords($data['body_keywords_fail'] ?? null),
            bodyKeywordsSuccess: self::normalizeKeywords($data['body_keywords_success'] ?? null),
            bodyKeywordsStart: self::normalizeKeywords($data['body_keywords_start'] ?? null),
            allowedSenders: self::normalizeSenders($data['allowed_senders'] ?? null),
        );
    }

    /**
     * Gibt `true` zurück, wenn mindestens eine Subject- oder Body-Keyword-Regel konfiguriert ist.
     */
    public function hasAnyKeywordRules(): bool
    {
        return $this->subjectKeywordsFail !== []
            || $this->subjectKeywordsSuccess !== []
            || $this->subjectKeywordsStart !== []
            || $this->bodyKeywordsFail !== []
            || $this->bodyKeywordsSuccess !== []
            || $this->bodyKeywordsStart !== [];
    }

    /**
     * @return list<string>
     */
    private static function normalizeKeywords(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $keywords = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                continue;
            }
            $trimmed = trim($item);
            if ($trimmed === '') {
                continue;
            }
            $keywords[] = $trimmed;
        }

        return array_values(array_unique($keywords));
    }

    /**
     * @return list<string>
     */
    private static function normalizeSenders(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $senders = [];
        foreach ($raw as $item) {
            if (!is_string($item)) {
                continue;
            }
            $normalized = strtolower(trim($item));
            if ($normalized === '') {
                continue;
            }
            $senders[] = $normalized;
        }

        return array_values(array_unique($senders));
    }
}
