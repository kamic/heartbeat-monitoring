<?php

declare(strict_types=1);

namespace App\Tests\Security;

use PHPUnit\Framework\TestCase;

/**
 * Deterministische Prüfung der Release-Build-Härtung & World4You-Deployment-Dokumentation
 * gemäß OWASP ASVS 5.0.0 V13.4.1, V13.4.2 und V15.2.3 (T7.2).
 */
final class ReleaseBuildTest extends TestCase
{
    private string $rootDir;

    protected function setUp(): void
    {
        $resolved = realpath(__DIR__ . '/../..');
        self::assertIsString($resolved);
        $this->rootDir = $resolved;
    }

    public function testReleaseBuildScriptEnforcesNoDevAuditAndForbiddenArtifactChecks(): void
    {
        $scriptPath = $this->rootDir . '/scripts/build-release.ps1';
        self::assertFileExists($scriptPath);

        $content = file_get_contents($scriptPath);
        self::assertIsString($content);

        // Produktions-Composer-Flags (ASVS V15.2.3)
        self::assertStringContainsString("'--no-dev'", $content);
        self::assertStringContainsString("'--optimize-autoloader'", $content);
        self::assertStringContainsString("'--classmap-authoritative'", $content);
        self::assertStringContainsString("'audit'", $content);
        self::assertStringContainsString("'--abandoned=report'", $content);

        // Verbotene Entwicklungs-, VCS- und Secret-Dateien (ASVS V13.4.1 / V13.4.2)
        foreach (
            [
                "'.git'",
                "'.agent-workspace'",
                "'tests'",
                "'config/bootstrap.php'",
                "'.env'",
                "'.htpasswd'",
                "'phpstan.neon'",
                "'phpunit.xml'",
                "'vendor/phpunit'",
                "'vendor/phpstan/phpstan'",
                "'vendor/phpstan/phpstan-strict-rules'",
            ] as $forbiddenMarker
        ) {
            self::assertStringContainsString(
                $forbiddenMarker,
                $content,
                sprintf('build-release.ps1 muss %s explizit blockieren.', $forbiddenMarker),
            );
        }

        // Pflicht-Schutzdateien im Release-Audit
        foreach (
            [
                "'config/.htaccess'",
                "'var/.htaccess'",
                "'public/.htaccess'",
                "'docs/sbom.cdx.json'",
                "'vendor/composer/installed.json'",
            ] as $requiredMarker
        ) {
            self::assertStringContainsString(
                $requiredMarker,
                $content,
                sprintf('build-release.ps1 muss Pflichtdatei %s prüfen.', $requiredMarker),
            );
        }
    }

    public function testProtectedDirectoriesCarryApacheDenyRules(): void
    {
        foreach (['config/.htaccess', 'var/.htaccess'] as $relativePath) {
            $fullPath = $this->rootDir . '/' . $relativePath;
            self::assertFileExists($fullPath);
            $content = file_get_contents($fullPath);
            self::assertIsString($content);
            self::assertStringContainsString('Require all denied', $content);
            self::assertStringContainsString('Deny from all', $content);
        }

        foreach (
            [
                'config/htaccess/README.md',
                'config/htaccess/two-subdomain-shared-docroot.htaccess.example',
                'config/htaccess/ui-subdomain.htaccess.example',
                'config/htaccess/ping-subdomain.htaccess.example',
            ] as $template
        ) {
            self::assertFileExists($this->rootDir . '/' . $template);
        }
    }

    public function testDeploymentChecklistCoversMandatoryGoLiveAndParallelRunSteps(): void
    {
        $checklistPath = $this->rootDir . '/docs/world4you-deployment-checklist.md';
        self::assertFileExists($checklistPath);

        $content = file_get_contents($checklistPath);
        self::assertIsString($content);

        foreach (
            [
                'scripts\build-release.ps1',
                '2-Subdomain',
                "Let's Encrypt",
                '.htpasswd',
                'config/bootstrap.php',
                'chmod 600',
                'cron-job.org',
                '/cron/run',
                'Qualys SSL Labs',
                '426',
                'healthchecks.io',
                'Parallelbetrieb',
                '.hbbak',
            ] as $expectedTopic
        ) {
            self::assertStringContainsString(
                $expectedTopic,
                $content,
                sprintf('Go-Live-Checkliste muss Thema "%s" abdecken.', $expectedTopic),
            );
        }
    }
}
