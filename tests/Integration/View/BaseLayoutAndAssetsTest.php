<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Bootstrap\ContainerFactory;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\UserRole;
use App\Tests\Support\TestDatabaseFactory;
use App\View\AppTwigExtension;
use App\View\SvgIconRegistry;
use App\View\Translator;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;
use Twig\Environment as TwigEnvironment;

/**
 * Integrations- und statische Sicherheits-Tests für Basis-Layout, i18n, CSS, SVG-Icons & Basis-JS (T6.1).
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V1.2.1: Kontextgerechte Ausgabekodierung (Twig Auto-Escaping / XSS-Schutz)
 * - V3.2.2: Sicheres Text-Rendering in JS (`textContent` statt `innerHTML`)
 * - V3.4.3: Strikte CSP-Konformität (0 Inline-Scripts/-Styles/-Handler, 0 externe CDN-URLs)
 * - V15.3.6: Prototype-Pollution-sicheres JS (`Set`, `Map`, `WeakMap`, `Object.freeze`)
 */
final class BaseLayoutAndAssetsTest extends TestCase
{
    public function testTranslatorResolvesGermanKeysPlaceholdersAndRejectsTraversalLocales(): void
    {
        $rootPath = dirname(__DIR__, 3);
        $translator = new Translator($rootPath . '/resources/lang', 'de');

        self::assertSame('de', $translator->getLocale());
        self::assertTrue($translator->has('status.up'));
        self::assertSame('Online', $translator->trans('status.up'));
        self::assertSame('vor 5 Min.', $translator->trans('common.ago_minutes', ['count' => 5]));
        self::assertSame('unbekannt.schluessel', $translator->trans('unbekannt.schluessel'));

        $this->expectException(InvalidArgumentException::class);
        new Translator($rootPath . '/resources/lang', '../etc/passwd');
    }

    public function testTwigExtensionProvidesSafeHelpersAndRejectsUnsafeAssetsOrIcons(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $container = ContainerFactory::create($config);

        /** @var AppTwigExtension $ext */
        $ext = $container->get(AppTwigExtension::class);

        self::assertSame('badge--up', $ext->statusBadgeClass(DeviceStatus::Up));
        self::assertSame('badge--down', $ext->statusBadgeClass(DeviceStatus::Down));
        self::assertSame('badge--warning', $ext->statusBadgeClass(DeviceStatus::Warning));
        self::assertSame('badge--started', $ext->statusBadgeClass(DeviceStatus::Started));
        self::assertSame('badge--paused', $ext->statusBadgeClass(DeviceStatus::Paused));
        self::assertSame('badge--new', $ext->statusBadgeClass(DeviceStatus::New));
        self::assertSame('badge--neutral', $ext->statusBadgeClass('unbekannt'));

        self::assertSame('Ausfall', $ext->statusLabel(DeviceStatus::Down));
        self::assertSame('Online', $ext->statusLabel('up'));

        $utc = new DateTimeImmutable('2026-07-15 12:30:00', new DateTimeZone('UTC'));
        self::assertSame('15.07.2026 14:30:00', $ext->formatDatetime($utc, 'Europe/Vienna'));
        self::assertSame('–', $ext->formatDatetime(null));

        $ref = new DateTimeImmutable('2026-07-15 12:35:00', new DateTimeZone('UTC'));
        self::assertSame('vor 5 Min.', $ext->formatRelativeTime($utc, $ref));
        self::assertSame('Noch nie', $ext->formatRelativeTime(null, $ref));

        $cssUrl = $ext->assetUrl('css/app.css');
        self::assertMatchesRegularExpression('#^/assets/css/app\.css\?v=[0-9a-f]{12}$#', $cssUrl);

        $csrfHtml = $ext->csrfInput('abc" onclick="alert(1)');
        self::assertStringContainsString('value="abc&quot; onclick=&quot;alert(1)"', $csrfHtml);
        self::assertStringNotContainsString('" onclick="', $csrfHtml);

        $iconHtml = $ext->svgIcon('shield', 'sm', 'Sicherheit <test>');
        self::assertStringContainsString('class="icon icon--sm"', $iconHtml);
        self::assertStringContainsString('aria-label="Sicherheit &lt;test&gt;"', $iconHtml);
        self::assertStringContainsString('#icon-shield', $iconHtml);

        self::assertTrue($ext->isActiveNav('/locations/42', '/locations'));
        self::assertFalse($ext->isActiveNav('/locations', '/'));
        self::assertTrue($ext->isActiveNav('/', '/'));

        try {
            $ext->assetUrl('../config/bootstrap.php');
            self::fail('Path Traversal in assetUrl() muss abgewiesen werden.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('Asset-Pfad', $e->getMessage());
        }

        try {
            $ext->assetUrl('https://cdn.example.com/app.css');
            self::fail('Externe URL in assetUrl() muss abgewiesen werden.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('Asset-Pfad', $e->getMessage());
        }

        try {
            $ext->svgIcon('evil" onload="alert(1)');
            self::fail('Nicht allowlistetes SVG-Icon muss abgewiesen werden.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('SVG-Icon', $e->getMessage());
        }
    }

    public function testBaseLayoutAndAuthTemplatesEscapeXssPayloadsAndRespectRoles(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $container = ContainerFactory::create($config);

        /** @var TwigEnvironment $twig */
        $twig = $container->get(TwigEnvironment::class);

        $xssPayload = '<script>alert("xss")</script>" onmouseover="alert(1)';

        // 1. Login-Template mit bösartiger Fehlermeldung und Identifier-Wert (ASVS V1.2.1)
        $loginHtml = $twig->render('auth/login.html.twig', [
            'csrf_token' => 'csrf-"onfocus="alert(1)',
            'error' => $xssPayload,
            'identifier' => $xssPayload,
        ]);

        self::assertStringContainsString('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', $loginHtml);
        self::assertStringNotContainsString('<script>alert', $loginHtml);
        self::assertStringNotContainsString('" onmouseover="alert(1)', $loginHtml);
        self::assertStringContainsString('/assets/css/app.css', $loginHtml);
        self::assertStringContainsString('/assets/js/app.js', $loginHtml);
        self::assertStringContainsString('/assets/icons/favicon.svg', $loginHtml);

        // 2. Basis-Layout für Viewer: keine Admin-Links sichtbar, XSS im App-Namen & Flash escaped
        $viewer = new User('viewer_user', 'viewer@example.test', 'hash-placeholder', UserRole::Viewer);
        $viewerHtml = $twig->render('layout/base.html.twig', [
            'app_name' => 'Monitor ' . $xssPayload,
            'current_user' => $viewer,
            'current_path' => '/locations',
            'csrf_token' => 'token123',
            'flash_messages' => [
                ['type' => 'warning', 'message' => $xssPayload],
            ],
        ]);

        self::assertStringNotContainsString('<script>alert', $viewerHtml);
        self::assertStringContainsString('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', $viewerHtml);
        self::assertStringContainsString('href="/locations"', $viewerHtml);
        self::assertStringContainsString('<span>Konto</span>', $viewerHtml);
        self::assertStringNotContainsString('data-nav-dropdown', $viewerHtml);
        self::assertStringNotContainsString('id="nav-admin-menu"', $viewerHtml);
        self::assertStringNotContainsString('href="/admin/users"', $viewerHtml);
        self::assertStringNotContainsString('href="/admin/settings"', $viewerHtml);
        self::assertStringNotContainsString('href="/admin/system-updates"', $viewerHtml);
        self::assertStringNotContainsString('href="/admin/audit-log"', $viewerHtml);
        self::assertStringNotContainsString('href="/admin/backup"', $viewerHtml);

        // 3. Basis-Layout für Admin: Admin-Dropdown (E-012) aktiv auf `/admin/*` & alle 5 Admin-Links vorhanden
        $admin = new User('admin_user', 'admin@example.test', 'hash-placeholder', UserRole::Admin);
        $adminHtml = $twig->render('layout/base.html.twig', [
            'app_name' => 'Heartbeat Monitoring',
            'current_user' => $admin,
            'current_path' => '/admin/system-updates',
            'csrf_token' => 'token456',
        ]);

        self::assertStringContainsString('data-nav-dropdown', $adminHtml);
        self::assertStringContainsString('id="nav-admin-menu"', $adminHtml);
        self::assertStringContainsString('data-nav-active="true"', $adminHtml);
        self::assertStringContainsString('<span>Admin</span>', $adminHtml);
        self::assertStringContainsString('href="/admin/users"', $adminHtml);
        self::assertStringContainsString('href="/admin/settings"', $adminHtml);
        self::assertStringContainsString('href="/admin/system-updates"', $adminHtml);
        self::assertStringContainsString('href="/admin/audit-log"', $adminHtml);
        self::assertStringContainsString('href="/admin/backup"', $adminHtml);
    }

    public function testAllSvgRegistryIconsExistInLocalSpriteAndAreScriptFree(): void
    {
        $rootPath = dirname(__DIR__, 3);
        $spritePath = $rootPath . '/public/assets/icons/sprite.svg';
        $faviconPath = $rootPath . '/public/assets/icons/favicon.svg';

        self::assertFileExists($spritePath);
        self::assertFileExists($faviconPath);

        $spriteContent = file_get_contents($spritePath);
        self::assertIsString($spriteContent);
        self::assertStringNotContainsString('<script', strtolower($spriteContent));

        $registry = new SvgIconRegistry();
        foreach ($registry->getAllowedIcons() as $iconName) {
            self::assertStringContainsString(
                sprintf('id="icon-%s"', $iconName),
                $spriteContent,
                sprintf('Icon "%s" fehlt in public/assets/icons/sprite.svg.', $iconName),
            );
        }
    }

    public function testStaticCspAndSecurityComplianceAcrossAllTemplatesAndAssets(): void
    {
        $rootPath = dirname(__DIR__, 3);
        $templateFiles = $this->collectFiles($rootPath . '/templates', ['twig']);
        self::assertNotEmpty($templateFiles);

        foreach ($templateFiles as $filePath) {
            $content = file_get_contents($filePath);
            self::assertIsString($content);

            // ASVS V3.4.3: Keine Inline-<script>-Tags (nur externes <script src="..."> zulässig)
            self::assertDoesNotMatchRegularExpression(
                '/<script(?![^>]*\bsrc\s*=)/i',
                $content,
                sprintf('Inline-<script> in Template gefunden: %s', $filePath),
            );

            // ASVS V3.4.3: Keine <style>-Tags und keine Inline-style="..."-Attribute in Web-UI-Templates
            // (HTML-E-Mail-Templates unter `templates/mail/` werden nicht über HTTP/CSP ausgeliefert und
            // benötigen Inline-Styles + Dark-Mode-<style> für Gmail/Outlook/Apple Mail, E-010).
            $normalizedPath = str_replace('\\', '/', $filePath);
            if (!str_contains($normalizedPath, '/templates/mail/')) {
                self::assertDoesNotMatchRegularExpression(
                    '/<style\b/i',
                    $content,
                    sprintf('Inline-<style> in Template gefunden: %s', $filePath),
                );
                self::assertDoesNotMatchRegularExpression(
                    '/\bstyle\s*=\s*["\']/i',
                    $content,
                    sprintf('Inline-style-Attribut in Template gefunden: %s', $filePath),
                );
            }

            // ASVS V3.4.3: Keine Inline-Event-Handler (onclick=, onload=, onerror=, onsubmit=, ...)
            self::assertDoesNotMatchRegularExpression(
                '/\bon[a-z]+\s*=/i',
                $content,
                sprintf('Inline-Event-Handler in Template gefunden: %s', $filePath),
            );

            // Keine javascript:-URLs und keine externen CDN-URLs
            self::assertDoesNotMatchRegularExpression(
                '/javascript\s*:/i',
                $content,
                sprintf('javascript:-URL in Template gefunden: %s', $filePath),
            );
            self::assertDoesNotMatchRegularExpression(
                '#https?://#i',
                $content,
                sprintf('Externe HTTP(S)-URL in Template gefunden: %s', $filePath),
            );
        }

        // CSS & SVG prüfen (0 externe URLs außer XML-Namespace, 0 <script>)
        $cssFiles = $this->collectFiles($rootPath . '/public/assets/css', ['css']);
        self::assertNotEmpty($cssFiles);
        foreach ($cssFiles as $cssPath) {
            $css = file_get_contents($cssPath);
            self::assertIsString($css);
            self::assertDoesNotMatchRegularExpression('#@import\b#i', $css, 'Kein @import in CSS erlaubt.');
            self::assertDoesNotMatchRegularExpression('#https?://#i', $css, 'Keine externen URLs in CSS erlaubt.');
            self::assertDoesNotMatchRegularExpression('#expression\s*\(#i', $css, 'Kein CSS expression() erlaubt.');
        }

        // JS prüfen (ASVS V3.2.2, V3.4.3, V15.3.6)
        $jsFiles = $this->collectFiles($rootPath . '/public/assets/js', ['js']);
        self::assertNotEmpty($jsFiles);
        foreach ($jsFiles as $jsPath) {
            $js = file_get_contents($jsPath);
            self::assertIsString($js);

            self::assertStringContainsString("'use strict';", $js);
            self::assertDoesNotMatchRegularExpression('/\b(innerHTML|outerHTML|insertAdjacentHTML)\b/', $js);
            self::assertDoesNotMatchRegularExpression('/\bdocument\.write\s*\(/', $js);
            self::assertDoesNotMatchRegularExpression('/\beval\s*\(/', $js);
            self::assertDoesNotMatchRegularExpression('/\bnew\s+Function\b/', $js);
            self::assertDoesNotMatchRegularExpression('/__proto__|constructor\.prototype/', $js);
            self::assertDoesNotMatchRegularExpression('#https?://#i', $js);
        }

        $appJs = file_get_contents($rootPath . '/public/assets/js/app.js');
        self::assertIsString($appJs);
        self::assertStringContainsString('new Set(', $appJs);
        self::assertStringContainsString('new Map(', $appJs);
        self::assertStringContainsString('new WeakMap(', $appJs);
        self::assertStringContainsString('Object.freeze(', $appJs);
        self::assertStringContainsString('.textContent', $appJs);
    }

    public function testHiddenAttributeRuleAndCloudBackupProviderVisibilityDefaults(): void
    {
        $rootPath = dirname(__DIR__, 3);

        $appCss = file_get_contents($rootPath . '/public/assets/css/app.css');
        self::assertIsString($appCss);
        self::assertMatchesRegularExpression('/\[hidden\][\s\S]{0,40}display:\s*none\s*!important;/', $appCss);

        $backupTemplate = file_get_contents($rootPath . '/templates/admin/backup.html.twig');
        self::assertIsString($backupTemplate);
        self::assertStringContainsString('data-cloud-provider-fields="google_drive"', $backupTemplate);
        foreach (['s3', 'webdav', 'dropbox'] as $provider) {
            self::assertMatchesRegularExpression(
                '/class="[^"]*\bis-hidden\b[^"]*"\s+data-cloud-provider-fields="' . $provider . '"\s+hidden>/',
                $backupTemplate,
            );
            self::assertMatchesRegularExpression(
                '/class="[^"]*\bis-hidden\b[^"]*"\s+data-cloud-provider-help="' . $provider . '"\s+hidden>/',
                $backupTemplate,
            );
        }

        $appJs = file_get_contents($rootPath . '/public/assets/js/app.js');
        self::assertIsString($appJs);
        self::assertStringContainsString('data-cloud-provider-fields', $appJs);
        self::assertStringContainsString('data-cloud-provider-help', $appJs);
        self::assertStringContainsString('data-cloud-target-edit-toggle', $appJs);
        self::assertStringContainsString('data-cloud-target-edit-row', $appJs);
        self::assertStringContainsString('data-cloud-target-edit-close', $appJs);
        self::assertStringContainsString("classList.toggle('is-hidden'", $appJs);

        self::assertStringContainsString('data-cloud-target-edit-toggle="{{ target.id }}"', $backupTemplate);
        self::assertStringContainsString('class="cloud-target-edit-row is-hidden"', $backupTemplate);
        self::assertStringContainsString('action="/admin/backup/cloud/targets/{{ target.id }}"', $backupTemplate);
        self::assertStringContainsString('data-cloud-target-edit-close="{{ target.id }}"', $backupTemplate);
        self::assertStringContainsString('data-cloud-oauth-start-form', $backupTemplate);
        self::assertStringContainsString('data-cloud-oauth-client-error', $backupTemplate);
        self::assertStringContainsString('data-auto-scroll-alert', $backupTemplate);
        self::assertStringContainsString('data-cloud-oauth-start-form', $appJs);
        self::assertStringContainsString('allowedOAuthHosts', $appJs);
        self::assertStringContainsString('.cloud-target-edit-row td', $appCss);
        self::assertFileExists($rootPath . '/templates/admin/cloud_oauth_hop.html.twig');
        self::assertFileExists($rootPath . '/templates/admin/cloud_oauth_redirect.html.twig');
    }

    /**
     * @param list<string> $extensions
     *
     * @return list<string>
     */
    private function collectFiles(string $directory, array $extensions): array
    {
        if (!is_dir($directory)) {
            return [];
        }

        $files = [];
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory));
        /** @var SplFileInfo $file */
        foreach ($iterator as $file) {
            if (!$file->isFile()) {
                continue;
            }
            if (in_array(strtolower($file->getExtension()), $extensions, true)) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);

        return $files;
    }
}
