<?php

declare(strict_types=1);

namespace App\View;

use InvalidArgumentException;

/**
 * Schlanker, i18n-fähiger Übersetzungsdienst auf Basis lokaler PHP-Sprachdateien (ADR-12).
 *
 * Unterstützt Punkt-Notation (z. B. `status.up`) und sichere Platzhalter-Ersetzung
 * (`:name` / `{name}`) ohne dynamische Code-Ausführung oder Regex-Risiken.
 */
final class Translator
{
    /** @var array<string, mixed> */
    private array $messages = [];

    private readonly string $locale;

    public function __construct(
        private readonly string $langDirectory,
        string $locale = 'de',
    ) {
        if (preg_match('/^[a-z]{2}(?:_[A-Z]{2})?$/', $locale) !== 1) {
            throw new InvalidArgumentException('Ungültige Locale-Angabe.');
        }

        $this->locale = $locale;
        $this->messages = $this->loadMessages($locale);
    }

    public function getLocale(): string
    {
        return $this->locale;
    }

    public function has(string $key): bool
    {
        return $this->resolveValue($key) !== null;
    }

    /**
     * Übersetzt einen Schlüssel und ersetzt optionale Platzhalter (`:param` und `{param}`).
     *
     * Hinweis zu ASVS V1.2.1: Diese Methode liefert rohen Text zurück; das kontextgerechte
     * HTML-Escaping übernimmt ausschließlich Twig beim Rendern.
     *
     * @param array<string, string|int|float> $params
     */
    public function trans(string $key, array $params = []): string
    {
        $resolved = $this->resolveValue($key);
        $message = $resolved ?? $key;

        if ($params === []) {
            return $message;
        }

        $replacements = [];
        foreach ($params as $name => $value) {
            $stringValue = (string) $value;
            $replacements[':' . $name] = $stringValue;
            $replacements['{' . $name . '}'] = $stringValue;
        }

        return strtr($message, $replacements);
    }

    private function resolveValue(string $key): ?string
    {
        $trimmed = trim($key);
        if ($trimmed === '') {
            return null;
        }

        $segments = explode('.', $trimmed);
        $current = $this->messages;

        foreach ($segments as $segment) {
            if (!is_array($current) || !array_key_exists($segment, $current)) {
                return null;
            }
            $current = $current[$segment];
        }

        return is_string($current) ? $current : null;
    }

    /**
     * @return array<string, mixed>
     */
    private function loadMessages(string $locale): array
    {
        $path = rtrim($this->langDirectory, '/\\') . DIRECTORY_SEPARATOR . $locale . '.php';
        if (!is_file($path)) {
            throw new InvalidArgumentException(sprintf('Sprachdatei für Locale "%s" nicht gefunden.', $locale));
        }

        /** @var mixed $loaded */
        $loaded = require $path;
        if (!is_array($loaded)) {
            throw new InvalidArgumentException(sprintf('Sprachdatei für Locale "%s" muss ein Array zurückgeben.', $locale));
        }

        /** @var array<string, mixed> $loaded */
        return $loaded;
    }
}
