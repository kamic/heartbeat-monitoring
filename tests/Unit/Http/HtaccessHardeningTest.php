<?php

declare(strict_types=1);

namespace App\Tests\Unit\Http;

use PHPUnit\Framework\TestCase;

/**
 * Deterministische Prüfung der Apache-`.htaccess`-Härtung und 2-Subdomain-Vorlagen (T1.2).
 *
 * Verifiziert OWASP ASVS 5.0.0 V3.4.1–V3.4.6, V4.1.2, V13.4.1, V13.4.3, V13.4.4.
 */
final class HtaccessHardeningTest extends TestCase
{
    private string $rootDir;

    protected function setUp(): void
    {
        $this->rootDir = dirname(__DIR__, 3);
    }

    public function testPublicHtaccessEnforcesHardeningAndSharedHostingCompatibility(): void
    {
        $content = $this->readProjectFile('public/.htaccess');

        // ASVS V13.4.3: Kein Directory-Listing
        self::assertStringContainsString('Options -Indexes', $content);
        // ASVS V13.4.4: Kein HTTP TRACE/TRACK
        self::assertStringContainsString('TRACE|TRACK', $content);
        // ASVS V13.4.1: Dotfiles gesperrt, ACME-Challenge ausgenommen
        self::assertStringContainsString('RewriteRule "(^|/)\\." - [F,L]', $content);
        self::assertStringContainsString('\\.well-known/acme-challenge/', $content);
        // Authorization-Header für PHP/FastCGI erhalten
        self::assertStringContainsString('HTTP_AUTHORIZATION', $content);
        // Security-Header-Basis
        self::assertStringContainsString('Strict-Transport-Security "max-age=31536000; includeSubDomains" env=HTTPS', $content);
        self::assertStringContainsString('X-Content-Type-Options "nosniff"', $content);
        self::assertStringContainsString('Referrer-Policy "same-origin"', $content);
        self::assertStringContainsString('Cross-Origin-Embedder-Policy "require-corp"', $content);
        self::assertStringContainsString("object-src 'none'", $content);
        self::assertStringContainsString("base-uri 'none'", $content);
        self::assertStringContainsString("frame-ancestors 'none'", $content);
        self::assertStringNotContainsString('unsafe-inline', $content);

        // Keine Server-Config-Only-Direktiven (würden auf Shared-Hosting HTTP 500 auslösen)
        self::assertStringNotContainsString('TraceEnable', $content);
        self::assertStringNotContainsString('ServerTokens', $content);
    }

    public function testTwoSubdomainTemplatesIsolateHttpsRedirectAndHtpasswdToUiOnly(): void
    {
        $sharedTemplate = $this->readProjectFile('config/htaccess/two-subdomain-shared-docroot.htaccess.example');
        $uiTemplate = $this->readProjectFile('config/htaccess/ui-subdomain.htaccess.example');
        $pingTemplate = $this->readProjectFile('config/htaccess/ping-subdomain.htaccess.example');

        // Shared-Docroot-Vorlage: HTTPS-Redirect und .htpasswd strikt auf UI-Host begrenzt
        self::assertStringContainsString('RewriteCond %{HTTP_HOST} ^ops-example\\.deinedomain\\.at$ [NC]', $sharedTemplate);
        self::assertStringContainsString('AuthUserFile', $sharedTemplate);
        self::assertStringContainsString('%{HTTP_HOST} =~ /^ops-example\\.deinedomain\\.at$/i', $sharedTemplate);
        self::assertStringContainsString('Cross-Origin-Embedder-Policy "require-corp"', $sharedTemplate);
        self::assertStringNotContainsString('unsafe-inline', $sharedTemplate);

        // UI-Vorlage: HTTPS-Redirect + optionale .htpasswd + Blockierung von Ping-/Cron-Routen
        self::assertStringContainsString('RewriteRule ^ https://ops-example.deinedomain.at%{REQUEST_URI} [R=301,L,NE]', $uiTemplate);
        self::assertStringContainsString('AuthUserFile', $uiTemplate);
        self::assertStringContainsString('RewriteRule ^(ping|api|webhook|cron)(/|$) - [R=404,L,NC]', $uiTemplate);
        self::assertStringContainsString('Cross-Origin-Embedder-Policy "require-corp"', $uiTemplate);
        self::assertStringNotContainsString('unsafe-inline', $uiTemplate);

        // Ping-Vorlage (ASVS V4.1.2): KEIN HTTP→HTTPS-Redirect und KEIN .htpasswd!
        self::assertStringNotContainsString('AuthUserFile', $pingTemplate);
        self::assertStringNotContainsString('[R=301', $pingTemplate);
        self::assertStringNotContainsString('[R=302', $pingTemplate);
        self::assertStringContainsString('RewriteCond %{REQUEST_URI} !^/(ping|api|webhook|cron)(/|$) [NC]', $pingTemplate);
        self::assertStringContainsString('HTTP_AUTHORIZATION', $pingTemplate);
        self::assertStringContainsString('Cross-Origin-Embedder-Policy "require-corp"', $pingTemplate);
        self::assertStringContainsString('Cache-Control "no-store, no-cache, must-revalidate"', $pingTemplate);
        self::assertStringContainsString("default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'", $pingTemplate);
    }

    public function testConfigAndVarDirectoriesDenyDirectWebAccess(): void
    {
        foreach (['config/.htaccess', 'var/.htaccess'] as $relativePath) {
            $content = $this->readProjectFile($relativePath);
            self::assertStringContainsString('Require all denied', $content);
            self::assertStringContainsString('Deny from all', $content);
        }
    }

    private function readProjectFile(string $relativePath): string
    {
        $fullPath = $this->rootDir . '/' . $relativePath;
        self::assertFileExists($fullPath);
        $content = file_get_contents($fullPath);
        self::assertIsString($content);

        return $content;
    }
}
