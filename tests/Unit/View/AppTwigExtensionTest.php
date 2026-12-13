<?php

declare(strict_types=1);

namespace App\Tests\Unit\View;

use App\View\AppTwigExtension;
use App\View\SvgIconRegistry;
use App\View\Translator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Tests für `AppTwigExtension::assetUrl()` (B-007 / ZAP 10096).
 */
final class AppTwigExtensionTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hb-twig-ext-' . bin2hex(random_bytes(8));
        self::assertTrue(mkdir($base . DIRECTORY_SEPARATOR . 'css', 0750, true));
        $this->tempDir = $base;
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->tempDir);
    }

    public function testAssetUrlUsesTwelveCharSha256ContentHashInsteadOfUnixTimestamp(): void
    {
        $cssPath = $this->tempDir . DIRECTORY_SEPARATOR . 'css' . DIRECTORY_SEPARATOR . 'app.css';
        file_put_contents($cssPath, 'body { color: #111; }');
        touch($cssPath, 1734000000);

        $expectedHash = substr((string) hash_file('sha256', $cssPath), 0, 12);

        $ext = $this->createExtension($this->tempDir);
        $url = $ext->assetUrl('css/app.css');

        self::assertSame('/assets/css/app.css?v=' . $expectedHash, $url);
        self::assertMatchesRegularExpression('#^/assets/css/app\.css\?v=[0-9a-f]{12}$#', $url);
        self::assertStringNotContainsString('1734000000', $url);
    }

    public function testAssetUrlChangesHashWhenFileContentChanges(): void
    {
        $cssPath = $this->tempDir . DIRECTORY_SEPARATOR . 'css' . DIRECTORY_SEPARATOR . 'app.css';
        file_put_contents($cssPath, 'body { color: #111; }');
        $urlBefore = $this->createExtension($this->tempDir)->assetUrl('css/app.css');

        file_put_contents($cssPath, 'body { color: #222; }');
        $urlAfter = $this->createExtension($this->tempDir)->assetUrl('css/app.css');

        self::assertNotSame($urlBefore, $urlAfter);
        self::assertMatchesRegularExpression('#^/assets/css/app\.css\?v=[0-9a-f]{12}$#', $urlAfter);
    }

    public function testAssetUrlOmitsVersionQueryWhenFileDoesNotExist(): void
    {
        $ext = $this->createExtension($this->tempDir);

        self::assertSame('/assets/css/missing.css', $ext->assetUrl('css/missing.css'));
    }

    public function testAssetUrlRejectsTraversalAndExternalSchemes(): void
    {
        $ext = $this->createExtension($this->tempDir);

        foreach (['../secret.txt', 'https://cdn.example/app.js', '//cdn.example/app.js', ''] as $invalid) {
            try {
                $ext->assetUrl($invalid);
                self::fail(sprintf('Ungültiger Pfad "%s" wurde nicht abgewiesen.', $invalid));
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testRealProjectAssetsEmitNonTimestampContentHashes(): void
    {
        $rootDir = dirname(__DIR__, 3);
        $ext = $this->createExtension($rootDir . '/public/assets');

        foreach (['css/app.css', 'js/app.js', 'icons/favicon.svg'] as $asset) {
            $url = $ext->assetUrl($asset);
            self::assertMatchesRegularExpression('#^/assets/' . preg_quote($asset, '#') . '\?v=[0-9a-f]{12}$#', $url);
            $mtime = filemtime($rootDir . '/public/assets/' . $asset);
            self::assertIsInt($mtime);
            self::assertStringNotContainsString((string) $mtime, $url);
        }
    }

    private function createExtension(string $publicAssetsPath): AppTwigExtension
    {
        $rootDir = dirname(__DIR__, 3);

        return new AppTwigExtension(
            new Translator($rootDir . '/resources/lang', 'de'),
            new SvgIconRegistry(),
            $publicAssetsPath,
        );
    }

    private function removeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        $entries = scandir($dir);
        if (!is_array($entries)) {
            return;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $entry;
            if (is_dir($path)) {
                $this->removeDirectory($path);
            } else {
                unlink($path);
            }
        }

        rmdir($dir);
    }
}
