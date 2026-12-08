<?php

declare(strict_types=1);

namespace App\Application\Service\Device;

use Transliterator;

/**
 * Normalisiert Gerätenamen zu URL-sicheren Slugs (inkl. deutscher Umlaute) und löst Dubletten auf (`-2`, `-3`, ...).
 */
final readonly class SlugGenerator
{
    public const int MAX_LENGTH = 80;
    private const string FALLBACK_SLUG = 'device';

    /** @var array<string, string> */
    private const array GERMAN_MAP = [
        'Ä' => 'ae',
        'Ö' => 'oe',
        'Ü' => 'ue',
        'ä' => 'ae',
        'ö' => 'oe',
        'ü' => 'ue',
        'ß' => 'ss',
        'ẞ' => 'ss',
    ];

    /**
     * Erzeugt einen normalisierten Slug (kleingeschrieben, nur `a-z`, `0-9`, `-`, max. 80 Zeichen).
     */
    public function generate(string $input, int $maxLength = self::MAX_LENGTH): string
    {
        $replaced = strtr(trim($input), self::GERMAN_MAP);

        $transliterator = Transliterator::create('Any-Latin; Latin-ASCII; Lower()');
        if ($transliterator instanceof Transliterator) {
            $transliterated = $transliterator->transliterate($replaced);
            if (is_string($transliterated)) {
                $replaced = $transliterated;
            }
        }

        $lower = strtolower($replaced);
        $slug = preg_replace('/[^a-z0-9]+/', '-', $lower);
        $slug = is_string($slug) ? trim($slug, '-') : '';

        if ($slug === '') {
            $slug = self::FALLBACK_SLUG;
        }

        if (strlen($slug) > $maxLength) {
            $slug = rtrim(substr($slug, 0, $maxLength), '-');
            if ($slug === '') {
                $slug = self::FALLBACK_SLUG;
            }
        }

        return $slug;
    }

    /**
     * Prüft, ob ein manuell eingegebener Slug strikt dem erlaubten Format entspricht.
     */
    public function isValidSlug(string $slug): bool
    {
        if (strlen($slug) > self::MAX_LENGTH) {
            return false;
        }

        return preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/', $slug) === 1;
    }

    /**
     * Löst Dubletten innerhalb eines Standorts deterministisch auf (`basis`, `basis-2`, `basis-3`, ...).
     *
     * @param callable(string): bool $existsCallback Gibt `true` zurück, wenn der Kandidat bereits vergeben ist.
     */
    public function resolveUnique(string $baseSlug, callable $existsCallback): string
    {
        $normalizedBase = $this->isValidSlug($baseSlug) ? $baseSlug : $this->generate($baseSlug);

        if (!$existsCallback($normalizedBase)) {
            return $normalizedBase;
        }

        $counter = 2;
        while (true) {
            $suffix = '-' . $counter;
            $maxBaseLen = self::MAX_LENGTH - strlen($suffix);
            $truncatedBase = rtrim(substr($normalizedBase, 0, $maxBaseLen), '-');
            if ($truncatedBase === '') {
                $truncatedBase = self::FALLBACK_SLUG;
            }

            $candidate = $truncatedBase . $suffix;
            if (!$existsCallback($candidate)) {
                return $candidate;
            }

            $counter++;
        }
    }
}
