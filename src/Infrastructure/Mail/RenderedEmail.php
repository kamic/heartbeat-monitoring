<?php

declare(strict_types=1);

namespace App\Infrastructure\Mail;

/**
 * Gerenderte System-E-Mail bestehend aus HTML-Variante, Klartext-Fallback und Inline-CID-Grafiken (E-010).
 */
final readonly class RenderedEmail
{
    /**
     * @param array<string, string> $embeddedImages Map `cidName => absoluter Dateipfad`
     */
    public function __construct(
        public string $htmlBody,
        public string $textBody,
        public array $embeddedImages = [],
    ) {
    }
}
