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
        self::assertStringContainsString("'--locked'", $content);

        // Verbotene Entwicklungs-, VCS- und Secret-Dateien (ASVS V13.4.1 / V13.4.2)
        foreach (
            [
                "'.git'",
                "'.agents'",
                "'tests'",
                "'tools'",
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
        // Automatische Git-Tag-Erkennung in build-release.ps1
        self::assertStringContainsString('describe', $content);
        self::assertStringContainsString('--exact-match', $content);
    }

    public function testWslReleaseBuildScriptEnforcesHardeningAutoTagAndOutputOptions(): void
    {
        $scriptPath = $this->rootDir . '/scripts/build-release.sh';
        self::assertFileExists($scriptPath);

        $content = file_get_contents($scriptPath);
        self::assertIsString($content);

        // LF-Zeilenenden & strikter Bash-Modus
        self::assertStringStartsWith("#!/usr/bin/env bash\n", $content);
        self::assertStringNotContainsString("\r", $content, 'scripts/build-release.sh muss reine LF-Zeilenenden für WSL haben.');
        self::assertStringContainsString('set -euo pipefail', $content);

        // Produktions-Composer-Flags (ASVS V15.2.3)
        self::assertStringContainsString('--no-dev', $content);
        self::assertStringContainsString('--optimize-autoloader', $content);
        self::assertStringContainsString('--classmap-authoritative', $content);
        self::assertStringContainsString('audit --no-dev --abandoned=report --locked', $content);

        // Automatische Git-Tag-Auflösung, --version-Override, --output (inkl. wslpath), --zip-only, --with-checks
        self::assertStringContainsString('describe --tags --exact-match HEAD', $content);
        self::assertStringContainsString('describe --tags', $content);
        self::assertStringContainsString('--version', $content);
        self::assertStringContainsString('--output', $content);
        self::assertStringContainsString('wslpath -u', $content);
        self::assertStringContainsString('--zip-only', $content);
        self::assertStringContainsString('--with-checks', $content);

        // Verbotene Entwicklungs-, VCS- und Secret-Dateien (ASVS V13.4.1 / V13.4.2)
        foreach (
            [
                '".git"',
                '".agents"',
                '"tests"',
                '"tools"',
                '"config/bootstrap.php"',
                '".env"',
                '".htpasswd"',
                '"phpstan.neon"',
                '"phpunit.xml"',
                '"vendor/phpunit"',
                '"vendor/phpstan/phpstan"',
                '"vendor/phpstan/phpstan-strict-rules"',
            ] as $forbiddenMarker
        ) {
            self::assertStringContainsString(
                $forbiddenMarker,
                $content,
                sprintf('build-release.sh muss %s explizit blockieren.', $forbiddenMarker),
            );
        }

        // Pflicht-Schutzdateien im Release-Audit
        foreach (
            [
                '"config/.htaccess"',
                '"var/.htaccess"',
                '"public/.htaccess"',
                '"docs/sbom.cdx.json"',
                '"vendor/composer/installed.json"',
            ] as $requiredMarker
        ) {
            self::assertStringContainsString(
                $requiredMarker,
                $content,
                sprintf('build-release.sh muss Pflichtdatei %s prüfen.', $requiredMarker),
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
                'tools/preflight/index.php',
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

    public function testPreflightDiagnosticsScriptIsStandaloneHardenedAndRendersCleanHtml(): void
    {
        $preflightPath = $this->rootDir . '/tools/preflight/index.php';
        self::assertFileExists($preflightPath);

        $source = file_get_contents($preflightPath);
        self::assertIsString($source);

        // Strenge Typisierung & keine gefährlichen Sinks / kein phpinfo()-Aufruf / keine Benutzereingaben
        self::assertMatchesRegularExpression('/declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;/', $source);
        self::assertStringNotContainsString('vendor/autoload.php', $source);
        foreach (token_get_all($source) as $token) {
            if (is_array($token) && $token[0] === T_STRING) {
                self::assertNotSame(
                    'phpinfo',
                    strtolower($token[1]),
                    'Pre-Flight-Skript darf phpinfo() niemals aufrufen.',
                );
            }
        }
        foreach (['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SESSION', '$_ENV'] as $superglobal) {
            self::assertStringNotContainsString($superglobal, $source);
        }

        // Sicherheitsheader & Suchmaschinen-Sperre
        foreach (
            [
                'Content-Type: text/html; charset=UTF-8',
                'X-Content-Type-Options: nosniff',
                'Referrer-Policy: no-referrer',
                'X-Frame-Options: DENY',
                'X-Robots-Tag: noindex, nofollow, noarchive',
                'Cache-Control: no-store',
                'Content-Security-Policy:',
            ] as $headerLine
        ) {
            self::assertStringContainsString($headerLine, $source);
        }

        // Alle Pflicht-Extensions aus composer.json + MySQL & zlib müssen geprüft werden
        foreach (
            ['pdo', 'pdo_mysql', 'sodium', 'openssl', 'curl', 'mbstring', 'intl', 'bcmath', 'gmp', 'fileinfo', 'zlib'] as $ext
        ) {
            self::assertStringContainsString("'" . $ext . "'", $source);
        }

        // README muss ebenfalls auf das Pre-Flight-Skript verweisen
        $readme = file_get_contents($this->rootDir . '/README.md');
        self::assertIsString($readme);
        self::assertStringContainsString('tools/preflight/index.php', $readme);

        // Reales Ausführen im Output-Buffer und Prüfung der strukturierten HTML-Ausgabe
        ob_start();
        require $preflightPath;
        $html = ob_get_clean();

        self::assertIsString($html);
        self::assertStringContainsString('<!DOCTYPE html>', $html);
        self::assertStringContainsString('Heartbeat Monitoring – Webspace Pre-Flight-Check', $html);
        self::assertStringContainsString('1. PHP-Laufzeit &amp; Systembasis', $html);
        self::assertStringContainsString('2. PHP-Erweiterungen', $html);
        self::assertStringContainsString('3. Kryptografie- &amp; Laufzeit-Selbsttests', $html);
        self::assertStringContainsString('4. PHP-Konfiguration (php.ini) &amp; ASVS-Härtung', $html);
        self::assertStringContainsString('5. Webserver, HTTPS &amp; Berechtigungen', $html);
        self::assertStringContainsString('ext-sodium', $html);
        self::assertStringContainsString('PASSWORD_ARGON2ID', $html);
        self::assertStringNotContainsString('<script', strtolower($html));
    }

    public function testWslDevScriptAndRouterAreHardenedAndLfFormatted(): void
    {
        $devScriptPath = $this->rootDir . '/scripts/dev-up.sh';
        $routerPath = $this->rootDir . '/tools/dev-router.php';

        self::assertFileExists($devScriptPath);
        self::assertFileExists($routerPath);

        $script = file_get_contents($devScriptPath);
        self::assertIsString($script);
        self::assertStringStartsWith("#!/usr/bin/env bash\n", $script);
        self::assertStringNotContainsString("\r", $script, 'scripts/dev-up.sh muss reine LF-Zeilenenden für WSL haben.');
        self::assertStringContainsString('set -euo pipefail', $script);
        self::assertStringContainsString('migrations:migrate', $script);
        self::assertStringContainsString('tools/dev-router.php', $script);

        $router = file_get_contents($routerPath);
        self::assertIsString($router);
        self::assertMatchesRegularExpression('/declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;/', $router);
        self::assertStringContainsString("PHP_SAPI !== 'cli-server'", $router);
        self::assertStringContainsString('realpath(', $router);
    }

    public function testSftpDeployUpdateScriptsProtectInstanceFilesAndPreventCleartextPasswords(): void
    {
        $shPath = $this->rootDir . '/scripts/deploy-update.sh';
        $ps1Path = $this->rootDir . '/scripts/deploy-update.ps1';

        self::assertFileExists($shPath);
        self::assertFileExists($ps1Path);

        $sh = file_get_contents($shPath);
        $ps1 = file_get_contents($ps1Path);
        self::assertIsString($sh);
        self::assertIsString($ps1);

        // LF-Zeilenenden & strikter Bash-Modus
        self::assertStringStartsWith("#!/usr/bin/env bash\n", $sh);
        self::assertStringNotContainsString("\r", $sh, 'scripts/deploy-update.sh muss reine LF-Zeilenenden für WSL haben.');
        self::assertStringContainsString('set -euo pipefail', $sh);

        // Kein Klartext-Passwort als CLI-Parameter (OWASP ASVS)
        self::assertStringNotContainsString('--password)', $sh);
        self::assertStringNotContainsString('$Password', $ps1);

        foreach (['sh' => $sh, 'ps1' => $ps1] as $label => $content) {
            // Schutzliste für instanz-spezifische Dateien & Daten
            foreach (['config/bootstrap.php', 'config/.htpasswd', 'public/.htaccess', 'var/log'] as $protected) {
                self::assertStringContainsString(
                    $protected,
                    $content,
                    sprintf('deploy-update.%s muss %s explizit schützen.', $label, $protected),
                );
            }

            // SFTP-Staging-Swap, Cache-Invalidierung, Migrations-Schutz, Rollback
            foreach (
                [
                    'var/deploy-staging/',
                    'var/deploy-backups/',
                    'var/cache/twig',
                    'var/.deployed-release.json',
                    'rename ',
                ] as $featureMarker
            ) {
                self::assertStringContainsString(
                    $featureMarker,
                    $content,
                    sprintf('deploy-update.%s muss %s enthalten.', $label, $featureMarker),
                );
            }
        }

        // CLI-Optionen in WSL & PowerShell (inkl. --initial, 2-Subdomain-.htaccess & E-006 DB-Wartung)
        foreach (
            [
                '--dry-run',
                '--allow-migrations',
                '--rollback',
                '--health-url',
                '--identity-file',
                '--initial',
                '--ui-host',
                '--ping-host',
                '--db-status',
                '--db-migrate',
                '--db-reset',
                '--force-reset-db',
                '--yes-force-reset-db',
            ] as $opt
        ) {
            self::assertStringContainsString($opt, $sh);
        }
        foreach (
            [
                '$DryRun',
                '$AllowMigrations',
                '$Rollback',
                '$HealthUrl',
                '$IdentityFile',
                '$Initial',
                '$UiHost',
                '$PingHost',
                '$DbStatus',
                '$DbMigrate',
                '$DbReset',
                '$ForceResetDb',
                '$YesForceResetDb',
            ] as $param
        ) {
            self::assertStringContainsString($param, $ps1);
        }

        // E-006 SFTP-Einmal-Token-DB-Wartung (/cron/deploy-db & var/.deploy-task.json)
        foreach (['sh' => $sh, 'ps1' => $ps1] as $label => $content) {
            foreach (['var/.deploy-task.json', '/cron/deploy-db', '-chmod 600 var/.deploy-task.json', '-rm var/.deploy-task.json'] as $dbMarker) {
                self::assertStringContainsString(
                    $dbMarker,
                    $content,
                    sprintf('deploy-update.%s muss %s für E-006 enthalten.', $label, $dbMarker),
                );
            }
        }

        // Strenger --initial Pre-Flight-Schutz & -chmod 750 var/cache + var/log
        foreach (['sh' => $sh, 'ps1' => $ps1] as $label => $content) {
            foreach (['exists_bootstrap', 'exists_deployed', 'exists_index', '-chmod 750 var/cache', '-chmod 750 var/log', 'two-subdomain-shared-docroot.htaccess.example'] as $initMarker) {
                self::assertStringContainsString(
                    $initMarker,
                    $content,
                    sprintf('deploy-update.%s muss %s für --initial enthalten.', $label, $initMarker),
                );
            }
        }

        // B-002 Regression: nach `cd <remote-dir>` keine erneuten `cd <remote-dir>/...` (sonst Pfad-Dopplung bei relativem --remote-dir)
        self::assertStringNotContainsString('cd ${REMOTE_DIR}/', $sh);
        self::assertStringNotContainsString('cd $RemoteDir/', $ps1);

        // B-004 / B-005 Regression: curl nutzt explizit --http1.1 und -d "" (vermeidet curl-Exit-16 & POST->GET-Umwandlung)
        self::assertStringContainsString('curl --http1.1 -sS -X POST -d ""', $sh);
        self::assertStringContainsString("-Method Post -Body ''", $ps1);

        // E-014: .deploy.env Konfigurationsdatei (sicher ohne source/eval, Passwort-Verbot) & SFTP-Log-Download
        $examplePath = $this->rootDir . '/.deploy.env.example';
        self::assertFileExists($examplePath);
        $example = file_get_contents($examplePath);
        self::assertIsString($example);
        foreach (['DEPLOY_HOST=', 'DEPLOY_USER=', 'DEPLOY_REMOTE_DIR=', 'DEPLOY_SERVER_LOG_DIR', 'DEPLOY_LOCAL_LOG_DIR'] as $cfgKey) {
            self::assertStringContainsString($cfgKey, $example);
        }

        $gitignore = file_get_contents($this->rootDir . '/.gitignore');
        self::assertIsString($gitignore);
        self::assertStringContainsString('.deploy.env', $gitignore);
        self::assertStringContainsString('!.deploy.env.example', $gitignore);

        foreach (['--config', '--download-logs', '--logs-scope', '--server-log-dir', '--logs-dir', 'load_deploy_config', 'run_download_logs', '-get -p *'] as $shMarker) {
            self::assertStringContainsString($shMarker, $sh, sprintf('deploy-update.sh muss %s für E-014 enthalten.', $shMarker));
        }
        self::assertStringNotContainsString('source "$cfg_path"', $sh);
        self::assertStringNotContainsString('eval ', $sh);
        // B-012 Regression: unquoted `~/` in `${IDENTITY_FILE#~/}` wird in Bash zu `$HOME/` expandiert
        self::assertStringNotContainsString('${IDENTITY_FILE#~/}', $sh);
        self::assertStringContainsString('${IDENTITY_FILE:2}', $sh);

        foreach (['$Config', '$DownloadLogs', '$LogsScope', '$ServerLogDir', '$LogsDir', 'Import-DeployConfig', '-get -p *'] as $ps1Marker) {
            self::assertStringContainsString($ps1Marker, $ps1, sprintf('deploy-update.ps1 muss %s für E-014 enthalten.', $ps1Marker));
        }
        self::assertStringNotContainsString('Invoke-Expression', $ps1);

        // E-015: Webspace-Wipe / Werkszustand (--wipe-remote / -WipeRemote) mit zweistufigem Schutz
        foreach (['--wipe-remote', '--with-db-reset', '--yes-wipe-remote', 'run_wipe_remote', 'UNWIDERRUFLICHER WEBSPACE-WIPE', "exakt 'WIPE' eingeben"] as $shWipe) {
            self::assertStringContainsString($shWipe, $sh, sprintf('deploy-update.sh muss %s für E-015 enthalten.', $shWipe));
        }
        foreach (['$WipeRemote', '$WithDbReset', '$YesWipeRemote', 'UNWIDERRUFLICHER WEBSPACE-WIPE', "exakt 'WIPE' eingeben"] as $ps1Wipe) {
            self::assertStringContainsString($ps1Wipe, $ps1, sprintf('deploy-update.ps1 muss %s für E-015 enthalten.', $ps1Wipe));
        }

        // E-016: Lokales Backup-Prüfskript (LF-Zeilenenden, kein --password-CLI-Argument)
        $verifyShPath = $this->rootDir . '/scripts/verify-backup.sh';
        self::assertFileExists($verifyShPath);
        $verifySh = file_get_contents($verifyShPath);
        self::assertIsString($verifySh);
        self::assertStringNotContainsString("\r", $verifySh, 'scripts/verify-backup.sh muss reine LF-Zeilenenden enthalten.');
        self::assertStringNotContainsString('--password', $verifySh);
        self::assertStringContainsString('tools/verify-backup.php', $verifySh);
        self::assertStringContainsString('tools/verify-backup-router.php', $verifySh);
    }
}
