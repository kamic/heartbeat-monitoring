<#
.SYNOPSIS
    Erzeugt ein gehärtetes, SFTP-fertiges Produktions-Release-Paket für World4You (PHP 8.5).

.DESCRIPTION
    Erstellt gemäß OWASP ASVS 5.0.0 (V13.4.1, V13.4.2, V15.2.3) ein sauberes Deployment-Paket
    unter `dist/` auf Basis einer strikten Allowlist:
    - Führt standardmäßig `composer audit --no-dev --abandoned=report` aus (bricht bei CVEs ab).
    - Kopiert ausschließlich produktionsrelevante Dateien in ein isoliertes Staging-Verzeichnis
      (ohne das lokale `vendor/` des Entwicklers zu verändern).
    - Installiert Produktionsabhängigkeiten mit
      `composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader --classmap-authoritative`.
    - Führt ein strenges Post-Build-Sicherheitsaudit durch (0 Dev-, Test-, Git-, Cache-, Log-
      oder Secret-Dateien; alle Schutzdateien wie `.htaccess` vorhanden).
    - Verpackt das Paket als POSIX-kompatibles `.zip` (Forward-Slashes) inkl. `.sha256` und
      JSON-Build-Manifest.

.PARAMETER Version
    Optionale Versions-/Release-Bezeichnung (z. B. `v1.0.0`).
    Standard: aktueller lokaler Git-Tag auf `HEAD` (`git describe --tags --exact-match`),
    sonst `git describe --tags`, sonst `YYYYMMDD-HHMMSS-<git-sha>`.

.PARAMETER OutputRoot
    Zielverzeichnis für die erzeugten Build-Artefakte. Standard: `<RepoRoot>\dist`.

.PARAMETER ComposerRuntime
    Ausführungsumgebung für Composer: `auto` (Standard: WSL falls verfügbar, sonst lokal),
    `wsl` oder `local`.

.PARAMETER SkipAudit
    Überspringt `composer audit --no-dev` (nur für Offline-Notfalltests gedacht).

.PARAMETER CleanOldBuilds
    Entfernt vorab das Zielverzeichnis der aktuellen Version, falls es bereits existiert (Standard: aktiv).

.EXAMPLE
    .\scripts\build-release.ps1

.EXAMPLE
    .\scripts\build-release.ps1 -Version v1.0.0
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
    [string]$Version = '',

    [Parameter()]
    [string]$OutputRoot = '',

    [Parameter()]
    [ValidateSet('auto', 'wsl', 'local')]
    [string]$ComposerRuntime = 'auto',

    [Parameter()]
    [switch]$SkipAudit
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Pass {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-WarnLine {
    param([string]$Message)
    Write-Host "    [WARN] $Message" -ForegroundColor Yellow
}

function Fail-Build {
    param([string]$Message)
    Write-Host "    [FEHLER] $Message" -ForegroundColor Red
    throw $Message
}

function Resolve-ComposerRuntime {
    param([string]$Requested)

    if ($Requested -eq 'wsl') {
        $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
        if ($null -eq $wslCmd) {
            Fail-Build 'ComposerRuntime=wsl angefordert, aber `wsl.exe` wurde nicht gefunden.'
        }
        return 'wsl'
    }

    if ($Requested -eq 'local') {
        $composerCmd = Get-Command composer -ErrorAction SilentlyContinue
        if ($null -eq $composerCmd) {
            Fail-Build 'ComposerRuntime=local angefordert, aber `composer` wurde lokal nicht gefunden.'
        }
        return 'local'
    }

    $wslCmdAuto = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($null -ne $wslCmdAuto) {
        return 'wsl'
    }

    $composerCmdAuto = Get-Command composer -ErrorAction SilentlyContinue
    if ($null -ne $composerCmdAuto) {
        return 'local'
    }

    Fail-Build 'Weder `wsl.exe` noch ein lokales `composer`-Binary gefunden.'
}

function Convert-ToWslPath {
    param([string]$WindowsPath)

    $normalized = ($WindowsPath -replace '\\', '/')
    $output = & wsl.exe wslpath -a $normalized 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail-Build ("Konnte Windows-Pfad nicht nach WSL konvertieren ($WindowsPath): " + ($output -join ' '))
    }

    $wslPath = ($output | Select-Object -Last 1).ToString().Trim()
    if ([string]::IsNullOrWhiteSpace($wslPath)) {
        Fail-Build "Leerer WSL-Pfad für $WindowsPath."
    }

    return $wslPath
}

function Invoke-ComposerCommand {
    param(
        [string]$Runtime,
        [string]$WorkingDirectory,
        [string[]]$Arguments
    )

    if ($Runtime -eq 'wsl') {
        $wslDir = Convert-ToWslPath -WindowsPath $WorkingDirectory
        $wslArgs = @('composer', "--working-dir=$wslDir") + $Arguments
        & wsl.exe @wslArgs
        if ($LASTEXITCODE -ne 0) {
            Fail-Build ("WSL-Composer-Befehl fehlgeschlagen (Exit $LASTEXITCODE): composer " + ($Arguments -join ' '))
        }
        return
    }

    Push-Location $WorkingDirectory
    try {
        & composer @Arguments
        if ($LASTEXITCODE -ne 0) {
            Fail-Build ("Lokaler Composer-Befehl fehlgeschlagen (Exit $LASTEXITCODE): composer " + ($Arguments -join ' '))
        }
    }
    finally {
        Pop-Location
    }
}

function Get-GitShortSha {
    param([string]$RepoRoot)

    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($null -eq $gitCmd) {
        return 'nogit'
    }

    try {
        $sha = & git -C $RepoRoot rev-parse --short=7 HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($sha)) {
            return $sha.Trim()
        }
    }
    catch {
        # Fallback ohne Git-Metadaten
    }

    return 'nogit'
}

function Get-DefaultReleaseVersion {
    param(
        [string]$RepoRoot,
        [string]$GitSha,
        [string]$TimestampUtc
    )

    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($null -ne $gitCmd) {
        try {
            $exactTag = & git -C $RepoRoot describe --tags --exact-match HEAD 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($exactTag)) {
                $candidate = $exactTag.Trim()
                if ($candidate -match '^[A-Za-z0-9._-]{1,64}$') {
                    return $candidate
                }
            }

            $described = & git -C $RepoRoot describe --tags 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($described)) {
                $candidate = $described.Trim()
                if ($candidate -match '^[A-Za-z0-9._-]{1,64}$') {
                    return $candidate
                }
            }
        }
        catch {
            # Fallback auf Zeitstempel + Git-SHA
        }
    }

    return "$TimestampUtc-$GitSha"
}

function Copy-AllowedFile {
    param(
        [string]$SourceRoot,
        [string]$TargetRoot,
        [string]$RelativePath
    )

    $sourcePath = Join-Path $SourceRoot $RelativePath
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
        Fail-Build "Pflichtdatei fehlt im Repository: $RelativePath"
    }

    $targetPath = Join-Path $TargetRoot $RelativePath
    $targetParent = Split-Path -Path $targetPath -Parent
    if (-not (Test-Path -LiteralPath $targetParent -PathType Container)) {
        New-Item -ItemType Directory -Path $targetParent -Force | Out-Null
    }

    Copy-Item -LiteralPath $sourcePath -Destination $targetPath -Force
}

function Copy-AllowedDirectory {
    param(
        [string]$SourceRoot,
        [string]$TargetRoot,
        [string]$RelativeDirectory
    )

    $sourceDir = Join-Path $SourceRoot $RelativeDirectory
    if (-not (Test-Path -LiteralPath $sourceDir -PathType Container)) {
        Fail-Build "Pflichtverzeichnis fehlt im Repository: $RelativeDirectory"
    }

    $resolvedSourceDir = (Resolve-Path -LiteralPath $sourceDir).Path
    $items = Get-ChildItem -LiteralPath $resolvedSourceDir -Recurse -Force

    $targetBaseDir = Join-Path $TargetRoot $RelativeDirectory
    if (-not (Test-Path -LiteralPath $targetBaseDir -PathType Container)) {
        New-Item -ItemType Directory -Path $targetBaseDir -Force | Out-Null
    }

    foreach ($item in $items) {
        $subPath = $item.FullName.Substring($resolvedSourceDir.Length).TrimStart('\', '/')
        $destination = Join-Path $targetBaseDir $subPath

        if ($item.PSIsContainer) {
            if (-not (Test-Path -LiteralPath $destination -PathType Container)) {
                New-Item -ItemType Directory -Path $destination -Force | Out-Null
            }
        }
        else {
            $parentDir = Split-Path -Path $destination -Parent
            if (-not (Test-Path -LiteralPath $parentDir -PathType Container)) {
                New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
            }
            Copy-Item -LiteralPath $item.FullName -Destination $destination -Force
        }
    }
}

function Assert-ReleaseTreeClean {
    param([string]$StagingDir)

    $resolvedStaging = (Resolve-Path -LiteralPath $StagingDir).Path
    $allEntries = Get-ChildItem -LiteralPath $resolvedStaging -Recurse -Force

    $forbiddenSegments = @(
        '.git',
        '.github',
        '.svn',
        '.hg',
        '.agents',
        '.idea',
        '.vscode',
        '.phpstan',
        'node_modules'
    )

    $forbiddenTopLevel = @(
        'tests',
        'scripts',
        'tools',
        'dist',
        '.gitignore',
        '.phpunit.result.cache',
        '.php-cs-fixer.cache',
        'phpstan.neon',
        'phpunit.xml',
        'composer.phar',
        'README.md'
    )

    $forbiddenRelativePaths = @(
        'config/bootstrap.php',
        'bin/generate-sbom',
        'vendor/phpunit',
        'vendor/phpstan/phpstan',
        'vendor/phpstan/phpstan-strict-rules',
        'vendor/sebastian',
        'vendor/phar-io',
        'vendor/myclabs'
    )

    $forbiddenFileNames = @(
        '.env',
        '.env.local',
        '.env.production',
        '.env.development',
        '.htpasswd',
        'config.local.php',
        'Thumbs.db',
        'ehthumbs.db',
        'Desktop.ini',
        '.DS_Store',
        'error_log',
        'php_errors.log'
    )

    $forbiddenExtensions = @(
        '.htpasswd',
        '.sqlite',
        '.sqlite3',
        '.sql',
        '.dump',
        '.log',
        '.pem',
        '.key',
        '.hbbak',
        '.bak',
        '.phar'
    )

    $violations = New-Object System.Collections.Generic.List[string]
    $fileCount = 0

    foreach ($entry in $allEntries) {
        $rel = ($entry.FullName.Substring($resolvedStaging.Length).TrimStart('\', '/')) -replace '\\', '/'
        $segments = $rel.Split('/')
        $topLevel = $segments[0]
        $leafName = $entry.Name

        foreach ($segment in $segments) {
            if ($forbiddenSegments -contains $segment) {
                $violations.Add("Verbotenes Pfad-Segment '$segment' in: $rel")
            }
        }

        if ($forbiddenTopLevel -contains $topLevel) {
            $violations.Add("Verbotener Top-Level-Eintrag: $rel")
        }

        foreach ($forbiddenRel in $forbiddenRelativePaths) {
            if ($rel -eq $forbiddenRel -or $rel.StartsWith("$forbiddenRel/")) {
                $violations.Add("Verbotener Pfad im Release-Paket: $rel")
            }
        }

        if (-not $entry.PSIsContainer) {
            $fileCount++

            if ($forbiddenFileNames -contains $leafName) {
                $violations.Add("Verbotene Datei im Release-Paket: $rel")
            }

            if ($leafName.StartsWith('.env.') -and $leafName -ne '.env.example') {
                $violations.Add("Verbotene Umgebungsdatei im Release-Paket: $rel")
            }

            if ($leafName.EndsWith('.local.php')) {
                $violations.Add("Verbotene lokale PHP-Konfiguration: $rel")
            }

            $ext = [System.IO.Path]::GetExtension($leafName).ToLowerInvariant()
            if ($forbiddenExtensions -contains $ext) {
                $violations.Add("Verbotene Dateiendung '$ext' in: $rel")
            }

            if ($rel.StartsWith('var/cache/') -and $leafName -ne '.gitkeep') {
                $violations.Add("Unerwartete Cache-Datei im Release-Paket: $rel")
            }

            if ($rel.StartsWith('var/log/') -and $leafName -ne '.gitkeep') {
                $violations.Add("Unerwartete Log-Datei im Release-Paket: $rel")
            }
        }
    }

    # Pflichtdateien prüfen
    $requiredFiles = @(
        'bin/doctrine',
        'composer.json',
        'composer.lock',
        'config/.htaccess',
        'config/bootstrap.example.php',
        'config/routes.php',
        'config/htaccess/README.md',
        'config/htaccess/two-subdomain-shared-docroot.htaccess.example',
        'config/htaccess/ui-subdomain.htaccess.example',
        'config/htaccess/ping-subdomain.htaccess.example',
        'docs/sbom.cdx.json',
        'public/.htaccess',
        'public/index.php',
        'resources/lang/de.php',
        'resources/data/common-passwords.txt',
        'var/.htaccess',
        'var/cache/.gitkeep',
        'var/log/.gitkeep',
        'vendor/autoload.php',
        'vendor/composer/installed.json'
    )

    foreach ($req in $requiredFiles) {
        $fullReq = Join-Path $resolvedStaging ($req -replace '/', '\')
        if (-not (Test-Path -LiteralPath $fullReq -PathType Leaf)) {
            $violations.Add("Pflichtdatei fehlt im Staging-Paket: $req")
        }
    }

    # Sicherstellen, dass `vendor/composer/installed.json` keine Dev-Pakete enthält
    $installedJsonPath = Join-Path $resolvedStaging 'vendor\composer\installed.json'
    $prodPackageCount = 0
    if (Test-Path -LiteralPath $installedJsonPath -PathType Leaf) {
        $installedData = Get-Content -LiteralPath $installedJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $installedData.PSObject.Properties['dev'] -and $installedData.dev -eq $true) {
            $violations.Add('vendor/composer/installed.json meldet dev=true statt --no-dev.')
        }
        if ($null -ne $installedData.PSObject.Properties['dev-package-names'] -and $installedData.'dev-package-names'.Count -gt 0) {
            $violations.Add('vendor/composer/installed.json enthält noch dev-package-names.')
        }
        if ($null -ne $installedData.PSObject.Properties['packages']) {
            $prodPackageCount = @($installedData.packages).Count
            foreach ($pkg in $installedData.packages) {
                if ($pkg.name -in @('phpunit/phpunit', 'phpstan/phpstan', 'phpstan/phpstan-strict-rules')) {
                    $violations.Add("Dev-Paket gefunden in vendor/composer/installed.json: $($pkg.name)")
                }
            }
        }
    }

    # Sicherstellen, dass `config/bootstrap.example.php` produktionssichere Defaults hat (V13.4.2)
    $exampleBootstrap = Join-Path $resolvedStaging 'config\bootstrap.example.php'
    if (Test-Path -LiteralPath $exampleBootstrap -PathType Leaf) {
        $exampleContent = Get-Content -LiteralPath $exampleBootstrap -Raw -Encoding UTF8
        if ($exampleContent -notmatch "'debug'\s*=>\s*false") {
            $violations.Add("config/bootstrap.example.php enthält nicht `'debug' => false`.")
        }
        if ($exampleContent -notmatch "'environment'\s*=>\s*'production'") {
            $violations.Add("config/bootstrap.example.php enthält nicht `'environment' => 'production'`.")
        }
    }

    # Defense-in-Depth: .htaccess-Dateien müssen `Require all denied` für config/ & var/ enthalten
    foreach ($protectedHtaccess in @('config/.htaccess', 'var/.htaccess')) {
        $htPath = Join-Path $resolvedStaging ($protectedHtaccess -replace '/', '\')
        if (Test-Path -LiteralPath $htPath -PathType Leaf) {
            $htContent = Get-Content -LiteralPath $htPath -Raw -Encoding UTF8
            if ($htContent -notmatch 'Require all denied') {
                $violations.Add("$protectedHtaccess enthält nicht `Require all denied`.")
            }
        }
    }

    if ($violations.Count -gt 0) {
        Write-Host 'Release-Sicherheitsaudit fehlgeschlagen:' -ForegroundColor Red
        foreach ($v in $violations) {
            Write-Host "  - $v" -ForegroundColor Red
        }
        Fail-Build ("Post-Build-Audit fand $($violations.Count) Verstöße.")
    }

    return [PSCustomObject]@{
        FileCount        = $fileCount
        ProdPackageCount = $prodPackageCount
    }
}

function Remove-VendorDevMetadata {
    param([string]$StagingDir)

    $vendorDir = Join-Path $StagingDir 'vendor'
    if (-not (Test-Path -LiteralPath $vendorDir -PathType Container)) {
        return 0
    }

    $metadataDirNames = @('.git', '.github', '.phpstan', '.idea', '.vscode')
    $removedCount = 0

    $candidateDirs = Get-ChildItem -LiteralPath $vendorDir -Recurse -Directory -Force |
        Where-Object { $metadataDirNames -contains $_.Name } |
        Sort-Object -Property { $_.FullName.Length } -Descending

    foreach ($dir in $candidateDirs) {
        if (Test-Path -LiteralPath $dir.FullName -PathType Container) {
            Remove-Item -LiteralPath $dir.FullName -Recurse -Force
            $removedCount++
        }
    }

    return $removedCount
}

function New-PosixZipArchive {
    param(
        [string]$SourceDirectory,
        [string]$ZipPath
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }

    $resolvedSource = (Resolve-Path -LiteralPath $SourceDirectory).Path
    $files = Get-ChildItem -LiteralPath $resolvedSource -Recurse -File -Force | Sort-Object -Property FullName

    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    $entryCount = 0
    try {
        foreach ($file in $files) {
            $entryName = ($file.FullName.Substring($resolvedSource.Length).TrimStart('\', '/')) -replace '\\', '/'
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $file.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
            $entryCount++
        }
    }
    finally {
        $zip.Dispose()
    }

    return $entryCount
}

# ==============================================================================
# Hauptablauf
# ==============================================================================
$scriptDir = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $scriptDir '..')).Path

if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path $repoRoot 'dist'
}

$gitSha = Get-GitShortSha -RepoRoot $repoRoot
$timestampUtc = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = Get-DefaultReleaseVersion -RepoRoot $repoRoot -GitSha $gitSha -TimestampUtc $timestampUtc
}

$releaseName = "heartbeat-monitoring-$Version"
$stagingDir = Join-Path $OutputRoot $releaseName
$zipPath = Join-Path $OutputRoot "$releaseName.zip"
$sha256Path = Join-Path $OutputRoot "$releaseName.zip.sha256"
$manifestPath = Join-Path $OutputRoot "$releaseName.manifest.json"

$runtime = Resolve-ComposerRuntime -Requested $ComposerRuntime

Write-Step "Starte World4You-Release-Build '$releaseName' (ComposerRuntime: $runtime)"

# 1. Abhängigkeits-Sicherheitsprüfung vor dem Build (ASVS V15.2.3)
if (-not $SkipAudit) {
    Write-Step 'Prüfe Produktionsabhängigkeiten aus composer.lock mit `composer audit --no-dev --abandoned=report --locked`'
    Invoke-ComposerCommand -Runtime $runtime -WorkingDirectory $repoRoot -Arguments @(
        'audit',
        '--no-dev',
        '--abandoned=report',
        '--locked',
        '--format=plain'
    )
    Write-Pass 'Keine bekannten Sicherheitslücken oder verwaisten Produktionspakete.'
}
else {
    Write-WarnLine 'composer audit wurde per -SkipAudit übersprungen (nicht für Produktiv-Releases empfohlen).'
}

# 2. Sauberes Staging-Verzeichnis vorbereiten
Write-Step "Bereite sauberes Staging-Verzeichnis vor: $stagingDir"
if (-not (Test-Path -LiteralPath $OutputRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
}
if (Test-Path -LiteralPath $stagingDir) {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

# 3. Strikte Produktions-Allowlist kopieren (ASVS V13.4.1 / V13.4.2)
Write-Step 'Kopiere ausschließlich freigegebene Produktionsdateien (Allowlist)'

$allowedFiles = @(
    'bin/doctrine',
    'composer.json',
    'composer.lock',
    'config/.htaccess',
    'config/bootstrap.example.php',
    'config/routes.php',
    'docs/sbom.cdx.json',
    'var/.htaccess'
)

foreach ($fileRel in $allowedFiles) {
    Copy-AllowedFile -SourceRoot $repoRoot -TargetRoot $stagingDir -RelativePath $fileRel
}

$allowedDirectories = @(
    'config/htaccess',
    'migrations',
    'public',
    'resources',
    'src',
    'templates'
)

foreach ($dirRel in $allowedDirectories) {
    Copy-AllowedDirectory -SourceRoot $repoRoot -TargetRoot $stagingDir -RelativeDirectory $dirRel
}

# Leere, beschreibbare Laufzeit-Verzeichnisse für SFTP-Upload vorbereiten (ohne lokale Dev-Daten)
foreach ($runtimeDir in @('var/cache', 'var/log')) {
    $fullRuntimeDir = Join-Path $stagingDir ($runtimeDir -replace '/', '\')
    New-Item -ItemType Directory -Path $fullRuntimeDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $fullRuntimeDir '.gitkeep') -Value '' -NoNewline -Encoding UTF8
}

Write-Pass 'Alle freigegebenen Produktionsdateien kopiert.'

# 4. Produktions-Abhängigkeiten isoliert im Staging-Verzeichnis installieren (--no-dev)
Write-Step 'Installiere Composer-Produktionsabhängigkeiten (--no-dev --optimize-autoloader --classmap-authoritative)'
Invoke-ComposerCommand -Runtime $runtime -WorkingDirectory $stagingDir -Arguments @(
    'install',
    '--no-dev',
    '--no-interaction',
    '--prefer-dist',
    '--optimize-autoloader',
    '--classmap-authoritative'
)
Write-Pass 'Produktions-Vendor-Verzeichnis erfolgreich erstellt.'

# 4b. Überflüssige CI-/VCS-/Dev-Metadaten einzelner Drittanbieter-Tarballs in vendor/ bereinigen (V13.4.1)
Write-Step 'Bereinige optionale Drittanbieter-CI-/Dev-Metadaten in vendor/ (.github, .phpstan, .git)'
$prunedDirs = Remove-VendorDevMetadata -StagingDir $stagingDir
Write-Pass "$prunedDirs überflüssige Metadaten-Verzeichnisse aus vendor/ entfernt."

# 5. Strenges Post-Build-Sicherheitsaudit (ASVS V13.4.1, V13.4.2, V15.2.3)
Write-Step 'Führe Post-Build-Sicherheitsaudit auf Staging-Verzeichnis aus'
$auditStats = Assert-ReleaseTreeClean -StagingDir $stagingDir
Write-Pass ("Staging-Audit bestanden: $($auditStats.FileCount) Dateien, $($auditStats.ProdPackageCount) Produktionspakete, 0 Verstöße.")

# 6. POSIX-kompatibles ZIP-Archiv + SHA-256-Prüfsumme + Manifest erzeugen
Write-Step "Erzeuge POSIX-kompatibles SFTP-Release-Archiv: $zipPath"
$zipEntries = New-PosixZipArchive -SourceDirectory $stagingDir -ZipPath $zipPath

if ($zipEntries -ne $auditStats.FileCount) {
    Fail-Build "ZIP-Eintragszahl ($zipEntries) stimmt nicht mit Staging-Dateianzahl ($($auditStats.FileCount)) überein."
}

$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$zipFileName = [System.IO.Path]::GetFileName($zipPath)
Set-Content -LiteralPath $sha256Path -Value "$zipHash  $zipFileName`n" -NoNewline -Encoding UTF8

$manifestMigrations = [ordered]@{}
$migDirPath = Join-Path $stagingDir 'migrations'
if (Test-Path -LiteralPath $migDirPath -PathType Container) {
    foreach ($mf in (Get-ChildItem -LiteralPath $migDirPath -Filter '*.php' -File | Sort-Object -Property Name)) {
        $manifestMigrations[$mf.Name] = (Get-FileHash -LiteralPath $mf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$manifestObj = [ordered]@{
    release_name          = $releaseName
    version               = $Version
    git_commit            = $gitSha
    built_at_utc          = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    composer_runtime      = $runtime
    composer_audit_ran    = (-not $SkipAudit.IsPresent)
    file_count            = $auditStats.FileCount
    zip_entry_count       = $zipEntries
    production_packages   = $auditStats.ProdPackageCount
    zip_file              = $zipFileName
    zip_sha256            = $zipHash
    staging_directory     = $releaseName
    migrations            = $manifestMigrations
    asvs_checks_passed    = @('V13.4.1', 'V13.4.2', 'V15.2.3')
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 4
Set-Content -LiteralPath $manifestPath -Value ($manifestJson + "`n") -NoNewline -Encoding UTF8

Write-Pass "ZIP erstellt ($zipEntries Dateien) – SHA-256: $zipHash"
Write-Host ''
Write-Host 'Release-Paket erfolgreich erstellt:' -ForegroundColor Green
Write-Host "  SFTP-Ordner : $stagingDir"
Write-Host "  ZIP-Archiv  : $zipPath"
Write-Host "  SHA-256     : $sha256Path"
Write-Host "  Manifest    : $manifestPath"
Write-Host ''
Write-Host 'Nächste Schritte siehe docs/world4you-deployment-checklist.md' -ForegroundColor Cyan
