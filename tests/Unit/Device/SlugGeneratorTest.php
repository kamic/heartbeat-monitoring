<?php

declare(strict_types=1);

namespace App\Tests\Unit\Device;

use App\Application\Service\Device\SlugGenerator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Unit-Tests für die deutsche Slug-Normalisierung & Dubletten-Auflösung (T3.3).
 */
final class SlugGeneratorTest extends TestCase
{
    private SlugGenerator $generator;

    protected function setUp(): void
    {
        $this->generator = new SlugGenerator();
    }

    #[DataProvider('slugNormalizationProvider')]
    public function testGenerateNormalizesGermanUmlautsAndSpecialChars(string $input, string $expected): void
    {
        self::assertSame($expected, $this->generator->generate($input));
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function slugNormalizationProvider(): array
    {
        return [
            'german_umlauts_lower' => ['Büro-NAS Ölheizung Größe', 'buero-nas-oelheizung-groesse'],
            'german_umlauts_upper' => ['Ärger Über Öffnung ß', 'aerger-ueber-oeffnung-ss'],
            'accented_unicode' => ['Café Résumé Naïve', 'cafe-resume-naive'],
            'multiple_separators' => ['  Proxmox__Node #01 / Haupt-Rack  ', 'proxmox-node-01-haupt-rack'],
            'only_symbols_fallback' => ['   !!!@@@   ', 'device'],
            'empty_fallback' => ['', 'device'],
        ];
    }

    public function testResolveUniqueAppendsIncrementingSuffixAndRespectsMaxLength(): void
    {
        $taken = ['nas-backup', 'nas-backup-2', 'nas-backup-3'];
        $resolved = $this->generator->resolveUnique(
            'nas-backup',
            static fn (string $candidate): bool => in_array($candidate, $taken, true),
        );
        self::assertSame('nas-backup-4', $resolved);

        // Überlanger Basis-Slug (80 Zeichen) bleibt auch mit Suffix `-2` <= 80 Zeichen
        $longBase = str_repeat('a', 80);
        $resolvedLong = $this->generator->resolveUnique(
            $longBase,
            static fn (string $candidate): bool => $candidate === $longBase,
        );
        self::assertLessThanOrEqual(SlugGenerator::MAX_LENGTH, strlen($resolvedLong));
        self::assertStringEndsWith('-2', $resolvedLong);
    }

    public function testIsValidSlugEnforcesStrictPattern(): void
    {
        self::assertTrue($this->generator->isValidSlug('a'));
        self::assertTrue($this->generator->isValidSlug('proxmox-node-01'));
        self::assertTrue($this->generator->isValidSlug(str_repeat('a', 80)));

        self::assertFalse($this->generator->isValidSlug(''));
        self::assertFalse($this->generator->isValidSlug('Upper-Case'));
        self::assertFalse($this->generator->isValidSlug('-leading'));
        self::assertFalse($this->generator->isValidSlug('trailing-'));
        self::assertFalse($this->generator->isValidSlug('under_score'));
        self::assertFalse($this->generator->isValidSlug(str_repeat('a', 81)));
    }
}
