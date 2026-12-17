<#
.SYNOPSIS
    Sicheres SFTP-Produktions-Update & Rollback für World4You (Windows PowerShell 5.1+).

.DESCRIPTION
    Aktualisiert eine laufende World4You-Produktionsinstanz per reinem SFTP
    (OpenSSH `sftp.exe` oder optional über WSL) mittels Staging-Swap, ohne
    MySQL-Datenbank, Benutzerdaten oder instanz-spezifische Konfiguration anzutasten:

    Strikt geschützt (NIEMALS im Upload, NIEMALS überschrieben/gelöscht):
      - config/bootstrap.php
      - config/.htpasswd
      - public/.htaccess
      - var/log/*
      - var/deploy-backups/*

    Sicherheits- & Betriebsmerkmale (OWASP ASVS 5.0.0 V13.3.1, V13.4.1, V13.4.2, V15.2.3):
      - Bewusst KEIN Klartext-Passwort-Parameter (SSH-Key via `-IdentityFile` oder
        interaktive OpenSSH-Passwortabfrage).
      - Automatischer Migrations-Schutz über `var/.deployed-release.json`
        (Abbruch mit Exit-Code 2 bei neuen/geänderten `migrations/*.php`, Override per `-AllowMigrations`).
      - Unterbrechungsfreier Upload nach `var/deploy-staging/stage-<ts>-<ver>/`,
        danach schneller Verzeichnis-Swap per SFTP-`rename` inkl. Cache-Invalidierung
        (`var/cache/twig`, `var/cache/doctrine`).
      - Rollback jederzeit über `-Rollback <prev-name>`.

.EXAMPLE
    .\scripts\deploy-update.ps1 -DryRun

.EXAMPLE
    .\scripts\deploy-update.ps1 -DownloadLogs

.EXAMPLE
    .\scripts\deploy-update.ps1 -HostName sftp.world4you.com -User ftp12345 -RemoteDir /home/.sites/123/site456/heartbeat-monitoring -DryRun

.EXAMPLE
    .\scripts\deploy-update.ps1 -HostName sftp.world4you.com -User ftp12345 -IdentityFile C:\Users\mkain\.ssh\id_ed25519 -RemoteDir /home/.sites/123/site456/heartbeat-monitoring -HealthUrl https://ops-example.deinedomain.at/login
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Config = '',

    [Parameter()]
    [ValidatePattern('^$|^[A-Za-z0-9._-]+$')]
    [string]$HostName = '',

    [Parameter()]
    [ValidatePattern('^$|^[A-Za-z0-9._@-]+$')]
    [string]$User = '',

    [Parameter()]
    [ValidateRange(1, 65535)]
    [int]$Port = 22,

    [Parameter()]
    [string]$RemoteDir = '',

    [Parameter()]
    [string]$IdentityFile = '',

    [Parameter()]
    [string]$ReleaseDir = '',

    [Parameter()]
    [ValidatePattern('^$|^[A-Za-z0-9._-]{1,64}$')]
    [string]$Version = '',

    [Parameter()]
    [switch]$WithChecks,

    [Parameter()]
    [switch]$SkipAudit,

    [Parameter()]
    [switch]$AllowMigrations,

    [Parameter()]
    [switch]$DryRun,

    [Parameter()]
    [switch]$Full,

    [Parameter()]
    [switch]$Initial,

    [Parameter()]
    [string]$UiHost = '',

    [Parameter()]
    [string]$PingHost = '',

    [Parameter()]
    [ValidatePattern('^$|^[A-Za-z0-9._-]{1,120}$')]
    [string]$Rollback = '',

    [Parameter()]
    [string]$HealthUrl = '',

    [Parameter()]
    [string]$SimulateRemoteJson = '',

    [Parameter()]
    [string]$SimulateRollbackManifest = '',

    [Parameter()]
    [switch]$DbStatus,

    [Parameter()]
    [switch]$DbMigrate,

    [Parameter()]
    [switch]$DbReset,

    [Parameter()]
    [switch]$ForceResetDb,

    [Parameter()]
    [switch]$YesForceResetDb,

    [Parameter()]
    [switch]$DownloadLogs,

    [Parameter()]
    [ValidateSet('all', 'app', 'server')]
    [string]$LogsScope = 'all',

    [Parameter()]
    [string]$ServerLogDir = '',

    [Parameter()]
    [string]$LogsDir = '',

    [Parameter()]
    [switch]$WipeRemote,

    [Parameter()]
    [switch]$WithDbReset,

    [Parameter()]
    [switch]$YesWipeRemote
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

$script:DeltaMaxFiles = 200
$script:AllowedDirPrefixes = @(
    'src/',
    'vendor/',
    'templates/',
    'resources/',
    'migrations/',
    'config/htaccess/',
    'public/assets/'
)
$script:TopProtectedDirs = @(
    'src', 'vendor', 'templates', 'resources', 'migrations',
    'config', 'config/htaccess', 'public', 'public/assets', 'bin', 'docs'
)
$script:AllowedSingleFiles = @(
    'public/index.php',
    'bin/doctrine',
    'composer.json',
    'composer.lock',
    'config/routes.php',
    'config/bootstrap.example.php',
    'docs/sbom.cdx.json'
)

function Test-SafeDeployRelPath {
    param([string]$RelPath)

    if ([string]::IsNullOrWhiteSpace($RelPath) -or $RelPath.StartsWith('/') -or $RelPath.Contains('..')) {
        return $false
    }
    if ($RelPath -match '[\x00-\x1F\x7F\s"''\\]') {
        return $false
    }
    if ($script:AllowedSingleFiles -contains $RelPath) {
        return $true
    }
    foreach ($prefix in $script:AllowedDirPrefixes) {
        if ($RelPath.StartsWith($prefix) -and $RelPath.Length -gt $prefix.Length) {
            return $true
        }
    }
    return $false
}

function Get-DeployFileHashes {
    param(
        [string]$BaseDir,
        [string[]]$Dirs,
        [string[]]$SingleFiles
    )

    $hashes = [ordered]@{}
    $baseClean = $BaseDir.TrimEnd('\', '/')
    $entries = New-Object System.Collections.Generic.List[object]

    foreach ($dir in $Dirs) {
        $absDir = Join-Path $baseClean ($dir -replace '/', '\')
        if (-not (Test-Path -LiteralPath $absDir -PathType Container)) {
            continue
        }
        foreach ($f in (Get-ChildItem -LiteralPath $absDir -Recurse -File)) {
            $rel = $f.FullName.Substring($baseClean.Length + 1) -replace '\\', '/'
            $entries.Add([PSCustomObject]@{ Rel = $rel; Full = $f.FullName })
        }
    }

    foreach ($sf in $SingleFiles) {
        $absFile = Join-Path $baseClean ($sf -replace '/', '\')
        if (Test-Path -LiteralPath $absFile -PathType Leaf) {
            $entries.Add([PSCustomObject]@{ Rel = $sf; Full = $absFile })
        }
    }

    $sorted = @($entries | Sort-Object -Property Rel -Unique)
    foreach ($item in $sorted) {
        $hashes[$item.Rel] = (Get-FileHash -LiteralPath $item.Full -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    return $hashes
}

function Get-ParentDirsAsc {
    param([string[]]$RelPaths)

    $dirMap = @{}
    foreach ($p in $RelPaths) {
        $idx = $p.LastIndexOf('/')
        $cur = if ($idx -gt 0) { $p.Substring(0, $idx) } else { '' }
        while (-not [string]::IsNullOrEmpty($cur)) {
            $depth = ($cur.Split('/')).Length
            $dirMap[$cur] = $depth
            $idx = $cur.LastIndexOf('/')
            $cur = if ($idx -gt 0) { $cur.Substring(0, $idx) } else { '' }
        }
    }

    $sorted = @($dirMap.GetEnumerator() | Sort-Object -Property Value, Name | ForEach-Object { $_.Key })
    return $sorted
}

function Get-ParentDirsDesc {
    param([string[]]$RelPaths)

    $asc = @(Get-ParentDirsAsc -RelPaths $RelPaths)
    [Array]::Reverse($asc)
    return $asc
}

function Format-ManifestSummary {
    param([System.Collections.IDictionary]$MetaObj)

    $summary = [ordered]@{}
    foreach ($k in $MetaObj.Keys) {
        if ($k -eq 'files') {
            $summary['files_count'] = $MetaObj[$k].Count
        }
        else {
            $summary[$k] = $MetaObj[$k]
        }
    }
    return (($summary | ConvertTo-Json -Depth 5) + "`n")
}

function Write-Pass {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-WarnLine {
    param([string]$Message)
    Write-Host "    [WARN] $Message" -ForegroundColor Yellow
}

function Fail-Deploy {
    param(
        [string]$Message,
        [int]$ExitCode = 1
    )
    Write-Host "    [FEHLER] $Message" -ForegroundColor Red
    exit $ExitCode
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Invoke-SftpBatch {
    param(
        [string]$BatchFile,
        [string]$SftpHost,
        [string]$SftpUser,
        [int]$SftpPort,
        [string]$KeyFile,
        [string]$OutputFile = ''
    )

    $sftpExe = Get-Command sftp.exe -ErrorAction SilentlyContinue
    if ($null -eq $sftpExe) {
        Fail-Deploy 'OpenSSH `sftp.exe` nicht gefunden. Bitte Windows OpenSSH Client installieren oder `./scripts/deploy-update.sh` in WSL nutzen.'
    }

    $argsList = @(
        '-P', "$SftpPort",
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=15'
    )
    if (-not [string]::IsNullOrWhiteSpace($KeyFile)) {
        $argsList += @('-i', $KeyFile, '-b', $BatchFile, "${SftpUser}@${SftpHost}")
        if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
            $captured = & $sftpExe.Source @argsList
            Write-Utf8NoBom -Path $OutputFile -Content (($captured -join "`n") + "`n")
        } else {
            & $sftpExe.Source @argsList
        }
        return $LASTEXITCODE
    }

    # Ohne SSH-Key: Batch über stdin ohne -b, damit OpenSSH Passwort interaktiv abfragen kann
    $argsList += @("${SftpUser}@${SftpHost}")
    if (-not [string]::IsNullOrWhiteSpace($OutputFile)) {
        $captured = Get-Content -LiteralPath $BatchFile -Raw | & $sftpExe.Source @argsList
        Write-Utf8NoBom -Path $OutputFile -Content (($captured -join "`n") + "`n")
    } else {
        Get-Content -LiteralPath $BatchFile -Raw | & $sftpExe.Source @argsList
    }
    return $LASTEXITCODE
}

function Copy-TreeStrict {
    param(
        [string]$SourceDir,
        [string]$TargetDir
    )
    if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
        Fail-Deploy "Pflichtverzeichnis fehlt im Release: $SourceDir"
    }
    $resolvedSource = (Resolve-Path -LiteralPath $SourceDir).Path
    if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
        New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    }
    $items = Get-ChildItem -LiteralPath $resolvedSource -Recurse -Force
    foreach ($item in $items) {
        $subPath = $item.FullName.Substring($resolvedSource.Length).TrimStart('\', '/')
        $dest = Join-Path $TargetDir $subPath
        if ($item.PSIsContainer) {
            if (-not (Test-Path -LiteralPath $dest -PathType Container)) {
                New-Item -ItemType Directory -Path $dest -Force | Out-Null
            }
        }
        else {
            $parent = Split-Path -Path $dest -Parent
            if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            Copy-Item -LiteralPath $item.FullName -Destination $dest -Force
        }
    }
}

# ------------------------------------------------------------------------------
# Konfigurationsdatei laden (.deploy.env / -Config, CLI überschreibt Config)
# ------------------------------------------------------------------------------
$scriptDir = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $scriptDir '..')).Path

function Import-DeployConfig {
    param(
        [string]$ConfigPath
    )

    $parsed = @{}
    $lines = Get-Content -LiteralPath $ConfigPath -Encoding UTF8
    $lineNo = 0
    foreach ($rawLine in $lines) {
        $lineNo++
        $trimmed = $rawLine.Trim()
        if ([string]::IsNullOrEmpty($trimmed) -or $trimmed.StartsWith('#')) {
            continue
        }
        $eqIdx = $trimmed.IndexOf('=')
        if ($eqIdx -lt 1) {
            Fail-Deploy "Ungültige Zeile $lineNo in $ConfigPath (erwartet KEY=VALUE)."
        }

        $key = $trimmed.Substring(0, $eqIdx).Trim()
        $val = $trimmed.Substring($eqIdx + 1).Trim()

        if ($val.Length -ge 2) {
            $firstChar = $val[0]
            $lastChar = $val[$val.Length - 1]
            if (($firstChar -eq '"' -and $lastChar -eq '"') -or ($firstChar -eq "'" -and $lastChar -eq "'")) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }

        if ($val -match '[\x00-\x1F\x7F]') {
            Fail-Deploy "Ungültige Steuerzeichen in $ConfigPath (Zeile $lineNo, Schlüssel '$key')."
        }

        $keyUpper = $key.ToUpperInvariant()
        if ($keyUpper -match 'PASSWORD|PASSWD|SECRET|TOKEN|PASS$') {
            Fail-Deploy "SICHERHEITSSTOPP (ASVS V13.3.1): Schlüssel '$key' in $ConfigPath (Zeile $lineNo) ist verboten. Keine Passwörter/Secrets in .deploy.env speichern!"
        }

        $allowedKeys = @(
            'DEPLOY_HOST',
            'DEPLOY_USER',
            'DEPLOY_PORT',
            'DEPLOY_REMOTE_DIR',
            'DEPLOY_IDENTITY_FILE',
            'DEPLOY_UI_HOST',
            'DEPLOY_PING_HOST',
            'DEPLOY_HEALTH_URL',
            'DEPLOY_SERVER_LOG_DIR',
            'DEPLOY_LOCAL_LOG_DIR'
        )
        if ($allowedKeys -notcontains $key) {
            Fail-Deploy "Unbekannter Schlüssel '$key' in $ConfigPath (Zeile $lineNo). Erlaubt: $($allowedKeys -join ', ')."
        }

        $parsed[$key] = $val
    }

    return $parsed
}

$defaultConfigPath = Join-Path $repoRoot '.deploy.env'
$loadedConfigPath = ''
if (-not [string]::IsNullOrWhiteSpace($Config)) {
    if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
        Fail-Deploy "Konfigurationsdatei nicht gefunden: $Config"
    }
    $loadedConfigPath = $Config
} elseif (Test-Path -LiteralPath $defaultConfigPath -PathType Leaf) {
    $loadedConfigPath = $defaultConfigPath
}

if (-not [string]::IsNullOrWhiteSpace($loadedConfigPath)) {
    $cfgValues = Import-DeployConfig -ConfigPath $loadedConfigPath
    if (-not $PSBoundParameters.ContainsKey('HostName') -and $cfgValues.ContainsKey('DEPLOY_HOST')) {
        $HostName = $cfgValues['DEPLOY_HOST']
    }
    if (-not $PSBoundParameters.ContainsKey('User') -and $cfgValues.ContainsKey('DEPLOY_USER')) {
        $User = $cfgValues['DEPLOY_USER']
    }
    if (-not $PSBoundParameters.ContainsKey('Port') -and $cfgValues.ContainsKey('DEPLOY_PORT') -and -not [string]::IsNullOrWhiteSpace($cfgValues['DEPLOY_PORT'])) {
        $parsedPort = 0
        if (-not [int]::TryParse($cfgValues['DEPLOY_PORT'], [ref]$parsedPort) -or $parsedPort -lt 1 -or $parsedPort -gt 65535) {
            Fail-Deploy "Ungültiger DEPLOY_PORT in ${loadedConfigPath}: '$($cfgValues['DEPLOY_PORT'])'"
        }
        $Port = $parsedPort
    }
    if (-not $PSBoundParameters.ContainsKey('RemoteDir') -and $cfgValues.ContainsKey('DEPLOY_REMOTE_DIR')) {
        $RemoteDir = $cfgValues['DEPLOY_REMOTE_DIR']
    }
    if (-not $PSBoundParameters.ContainsKey('IdentityFile') -and $cfgValues.ContainsKey('DEPLOY_IDENTITY_FILE')) {
        $IdentityFile = $cfgValues['DEPLOY_IDENTITY_FILE']
    }
    if (-not $PSBoundParameters.ContainsKey('UiHost') -and $cfgValues.ContainsKey('DEPLOY_UI_HOST')) {
        $UiHost = $cfgValues['DEPLOY_UI_HOST']
    }
    if (-not $PSBoundParameters.ContainsKey('PingHost') -and $cfgValues.ContainsKey('DEPLOY_PING_HOST')) {
        $PingHost = $cfgValues['DEPLOY_PING_HOST']
    }
    if (-not $PSBoundParameters.ContainsKey('HealthUrl') -and $cfgValues.ContainsKey('DEPLOY_HEALTH_URL')) {
        $HealthUrl = $cfgValues['DEPLOY_HEALTH_URL']
    }
    if (-not $PSBoundParameters.ContainsKey('ServerLogDir') -and $cfgValues.ContainsKey('DEPLOY_SERVER_LOG_DIR')) {
        $ServerLogDir = $cfgValues['DEPLOY_SERVER_LOG_DIR']
    }
    if (-not $PSBoundParameters.ContainsKey('LogsDir') -and $cfgValues.ContainsKey('DEPLOY_LOCAL_LOG_DIR')) {
        $LogsDir = $cfgValues['DEPLOY_LOCAL_LOG_DIR']
    }
    Write-Pass "Konfiguration geladen: $loadedConfigPath"
}

if (-not [string]::IsNullOrWhiteSpace($IdentityFile) -and ($IdentityFile.StartsWith('~/') -or $IdentityFile.StartsWith('~\'))) {
    $IdentityFile = Join-Path $env:USERPROFILE $IdentityFile.Substring(2)
}

# ------------------------------------------------------------------------------
# Parameter-Validierung
# ------------------------------------------------------------------------------
if ([string]::IsNullOrWhiteSpace($HostName)) {
    Fail-Deploy 'Pflichtparameter -HostName fehlt (per CLI oder DEPLOY_HOST in .deploy.env angeben).'
}
if ($HostName -notmatch '^[A-Za-z0-9._-]+$') {
    Fail-Deploy "Ungültiger Hostname: '$HostName'"
}
if ([string]::IsNullOrWhiteSpace($User)) {
    Fail-Deploy 'Pflichtparameter -User fehlt (per CLI oder DEPLOY_USER in .deploy.env angeben).'
}
if ($User -notmatch '^[A-Za-z0-9._@-]+$') {
    Fail-Deploy "Ungültiger Benutzername: '$User'"
}

$RemoteDir = $RemoteDir.TrimEnd('/')
if ([string]::IsNullOrWhiteSpace($RemoteDir) -or $RemoteDir -eq '/' -or $RemoteDir.Contains('..') -or ($RemoteDir -match '[\s"''\\]')) {
    Fail-Deploy "Ungültiger oder unsicherer -RemoteDir Pfad: '$RemoteDir'"
}

if (-not [string]::IsNullOrWhiteSpace($IdentityFile) -and -not (Test-Path -LiteralPath $IdentityFile -PathType Leaf)) {
    Fail-Deploy "SSH-Key-Datei nicht gefunden: $IdentityFile"
}

if (-not [string]::IsNullOrWhiteSpace($HealthUrl) -and -not $HealthUrl.StartsWith('https://')) {
    Fail-Deploy '-HealthUrl muss mit https:// beginnen.'
}

if ($Initial -and -not [string]::IsNullOrWhiteSpace($Rollback)) {
    Fail-Deploy '-Initial und -Rollback können nicht kombiniert werden.'
}

$dbActionList = @()
if ($DbStatus) { $dbActionList += 'status' }
if ($DbMigrate) { $dbActionList += 'migrate' }
if ($DbReset -or $ForceResetDb) { $dbActionList += 'reset' }
if ($dbActionList.Count -gt 1) {
    Fail-Deploy 'Nur eine -Db*-Aktion gleichzeitig zulässig.'
}
$dbAction = if ($dbActionList.Count -eq 1) { $dbActionList[0] } else { '' }

if (-not [string]::IsNullOrWhiteSpace($dbAction) -and ($Initial -or -not [string]::IsNullOrWhiteSpace($Rollback))) {
    Fail-Deploy '-Db* / -ForceResetDb kann nicht mit -Initial oder -Rollback kombiniert werden.'
}
if ($DownloadLogs -and ($Initial -or -not [string]::IsNullOrWhiteSpace($Rollback) -or -not [string]::IsNullOrWhiteSpace($dbAction))) {
    Fail-Deploy '-DownloadLogs kann nicht mit -Initial, -Rollback oder -Db* kombiniert werden.'
}
if ($WipeRemote -and ($Initial -or -not [string]::IsNullOrWhiteSpace($Rollback) -or -not [string]::IsNullOrWhiteSpace($dbAction) -or $DownloadLogs)) {
    Fail-Deploy '-WipeRemote kann nicht mit -Initial, -Rollback, -Db* oder -DownloadLogs kombiniert werden.'
}
if ($WithDbReset -and -not $WipeRemote) {
    Fail-Deploy '-WithDbReset ist nur zusammen mit -WipeRemote erlaubt.'
}
if ($WithDbReset -and [string]::IsNullOrWhiteSpace($PingHost)) {
    Fail-Deploy 'Für -WipeRemote -WithDbReset muss -PingHost oder DEPLOY_PING_HOST angegeben werden.'
}

if (-not [string]::IsNullOrWhiteSpace($ServerLogDir)) {
    $ServerLogDir = $ServerLogDir.TrimEnd('/')
    if ([string]::IsNullOrWhiteSpace($ServerLogDir) -or $ServerLogDir -eq '/' -or $ServerLogDir.Contains('..') -or ($ServerLogDir -match '[\s"''\\;]')) {
        Fail-Deploy "Ungültiger oder unsicherer -ServerLogDir Pfad: '$ServerLogDir'"
    }
}

if ($DownloadLogs -and $LogsScope -eq 'server' -and [string]::IsNullOrWhiteSpace($ServerLogDir)) {
    Fail-Deploy 'Für -LogsScope server muss -ServerLogDir oder DEPLOY_SERVER_LOG_DIR angegeben werden.'
}

if ([string]::IsNullOrWhiteSpace($LogsDir)) {
    $LogsDir = Join-Path $repoRoot 'var\log\remote'
} elseif (-not [System.IO.Path]::IsPathRooted($LogsDir)) {
    $LogsDir = Join-Path $repoRoot $LogsDir
}
$LogsDir = $LogsDir.TrimEnd('\', '/')
if ([string]::IsNullOrWhiteSpace($LogsDir) -or $LogsDir.Contains('..') -or ($LogsDir -match '["'';\x00-\x1F\x7F]')) {
    Fail-Deploy "Ungültiger oder unsicherer -LogsDir Pfad: '$LogsDir'"
}

$dnsRegex = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'

if (-not [string]::IsNullOrWhiteSpace($UiHost)) {
    if ($UiHost -notmatch $dnsRegex) {
        Fail-Deploy "Ungültiger -UiHost Hostname: '$UiHost'"
    }
    if (-not $Initial) {
        if ($PSBoundParameters.ContainsKey('UiHost')) {
            Fail-Deploy '-UiHost ist nur zusammen mit -Initial und -PingHost erlaubt.'
        }
        # Aus .deploy.env geladen: nur bei -Initial relevant, sonst ignorieren
        $UiHost = ''
    } elseif ([string]::IsNullOrWhiteSpace($PingHost)) {
        Fail-Deploy '-UiHost und -PingHost müssen gemeinsam angegeben werden.'
    }
}

if (-not [string]::IsNullOrWhiteSpace($PingHost)) {
    if ($PingHost -notmatch $dnsRegex) {
        Fail-Deploy "Ungültiger -PingHost Hostname: '$PingHost'"
    }
    if ($Initial -and [string]::IsNullOrWhiteSpace($UiHost)) {
        Fail-Deploy 'Bei -Initial müssen -UiHost und -PingHost gemeinsam angegeben werden.'
    }
    if (-not [string]::IsNullOrWhiteSpace($UiHost) -and $UiHost.ToLowerInvariant() -eq $PingHost.ToLowerInvariant()) {
        Fail-Deploy '-UiHost und -PingHost müssen unterschiedliche Subdomains sein (ADR-03 / ASVS V3.5.4).'
    }
}

if (-not [string]::IsNullOrWhiteSpace($dbAction) -and [string]::IsNullOrWhiteSpace($PingHost)) {
    Fail-Deploy "Für -Db* / -ForceResetDb muss -PingHost <ping-subdomain> angegeben werden."
}

$timestampUtc = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')

$tmpWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hm-deploy-" + [System.Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Path $tmpWorkDir -Force | Out-Null

function Invoke-RemoteDbTask {
    param(
        [string]$Action,
        [bool]$ForceReset,
        [string]$WorkDir
    )

    $endpointUrl = "https://$PingHost/cron/deploy-db"
    $taskJsonFile = Join-Path $WorkDir 'deploy-task.json'
    $taskJsonUnix = $taskJsonFile -replace '\\', '/'
    $uploadTaskBatch = Join-Path $WorkDir 'upload-db-task.sftp'
    $cleanupTaskBatch = Join-Path $WorkDir 'cleanup-db-task.sftp'

    if ($Action -eq 'reset' -and $ForceReset -and (-not $DryRun) -and (-not $YesForceResetDb)) {
        Write-WarnLine 'ACHTUNG: -ForceResetDb löscht ALLE Tabellen inkl. Benutzer, Geräte, Pings & Einstellungen unwiderruflich!'
        $confirmInput = Read-Host "Zum Fortfahren exakt 'RESET' eingeben"
        if ($confirmInput -ne 'RESET') {
            Fail-Deploy 'Force-Reset abgebrochen (Bestätigung nicht erteilt).'
        }
    }

    $tokenBytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($tokenBytes)
    }
    finally {
        $rng.Dispose()
    }
    $rawToken = ([System.BitConverter]::ToString($tokenBytes) -replace '-', '').ToLowerInvariant()

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($rawToken))
    }
    finally {
        $sha.Dispose()
    }
    $tokenHash = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    $expiresAtUtc = (Get-Date).ToUniversalTime().AddSeconds(300).ToString('yyyy-MM-ddTHH:mm:ssZ')

    $taskPayload = [ordered]@{
        action         = $Action
        force_reset    = $ForceReset
        token_hash     = $tokenHash
        expires_at_utc = $expiresAtUtc
    } | ConvertTo-Json -Depth 4
    Write-Utf8NoBom -Path $taskJsonFile -Content ($taskPayload + "`n")

    $uploadTaskLines = @(
        "cd $RemoteDir",
        "put `"$taskJsonUnix`" var/.deploy-task.json",
        '-chmod 600 var/.deploy-task.json'
    ) -join "`n"
    Write-Utf8NoBom -Path $uploadTaskBatch -Content ($uploadTaskLines + "`n")

    $cleanupTaskLines = @(
        "cd $RemoteDir",
        '-rm var/.deploy-task.json'
    ) -join "`n"
    Write-Utf8NoBom -Path $cleanupTaskBatch -Content ($cleanupTaskLines + "`n")

    if ($DryRun) {
        Write-WarnLine 'DRY-RUN aktiv – es wird KEINE Task-Datei hochgeladen und KEINE DB verändert.'
        Write-Host ''
        Write-Host '=== DRY-RUN Datenbank-Wartung ==='
        Write-Host "  Aktion          : $Action (force_reset=$ForceReset)"
        Write-Host "  Ziel-Endpunkt   : POST $endpointUrl"
        Write-Host '  Autorisierung   : SFTP var/.deploy-task.json (SHA-256-Hash, 5 Min TTL, Einmal-Verbrauch)'
        Write-Host ''
        Write-Host '--- Geplanter SFTP-Task-Upload ---'
        Write-Host $uploadTaskLines
        Write-Host ''
        Write-Host '--- Geplantes var/.deploy-task.json (ohne Klartext-Token) ---'
        Write-Host $taskPayload
        return
    }

    Write-Step "Autorisiere DB-Aktion '$Action' per SFTP-Einmal-Token (var/.deploy-task.json)..."
    $upCode = Invoke-SftpBatch -BatchFile $uploadTaskBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
    if ($upCode -ne 0) {
        Fail-Deploy "Upload von var/.deploy-task.json fehlgeschlagen (Exit $upCode)."
    }

    Write-Step "Führe DB-Aktion '$Action' über HTTPS aus: POST $endpointUrl"
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    $statusCode = 0
    $bodyText = ''
    try {
        $resp = Invoke-WebRequest -Uri $endpointUrl -Method Post -Body '' -Headers @{
            Authorization = "Bearer $rawToken"
            Accept        = 'application/json'
        } -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 0
        $statusCode = [int]$resp.StatusCode
        $bodyText = [string]$resp.Content
    }
    catch {
        if ($_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
            $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $bodyText = $reader.ReadToEnd()
            $reader.Dispose()
        }
        else {
            $bodyText = $_.Exception.Message
        }
    }

    if ($statusCode -ne 200) {
        Invoke-SftpBatch -BatchFile $cleanupTaskBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile | Out-Null
        Fail-Deploy "DB-Aktion '$Action' fehlgeschlagen (HTTP $statusCode): $bodyText"
    }

    Write-Pass "DB-Aktion '$Action' erfolgreich ausgeführt (HTTP 200)."
    Write-Host $bodyText
}

try {
    # ==========================================================================
    # MODUS C: STANDALONE DATENBANK-WARTUNG (SFTP-EINMAL-TOKEN + HTTPS, E-006)
    # ==========================================================================
    if (-not [string]::IsNullOrWhiteSpace($dbAction)) {
        Invoke-RemoteDbTask -Action $dbAction -ForceReset ([bool]$ForceResetDb) -WorkDir $tmpWorkDir
        exit 0
    }

    # ==========================================================================
    # MODUS D: SFTP-LOG-DOWNLOAD (-DownloadLogs, E-014)
    # ==========================================================================
    if ($DownloadLogs) {
        $appRemote = "$RemoteDir/var/log"
        $appLocal = Join-Path $LogsDir 'app'
        $serverLocal = Join-Path $LogsDir 'server'
        $batchFile = Join-Path $tmpWorkDir 'download-logs.sftp'

        $fetchApp = ($LogsScope -eq 'all' -or $LogsScope -eq 'app')
        $fetchServer = $false
        if ($LogsScope -eq 'all' -or $LogsScope -eq 'server') {
            if (-not [string]::IsNullOrWhiteSpace($ServerLogDir)) {
                $fetchServer = $true
            } elseif ($LogsScope -eq 'all') {
                Write-WarnLine 'Kein Server-Log-Verzeichnis konfiguriert (DEPLOY_SERVER_LOG_DIR / -ServerLogDir) – lade nur App-Logs.'
            }
        }

        $batchLines = New-Object 'System.Collections.Generic.List[string]'
        if ($fetchApp) {
            if (-not $DryRun) {
                New-Item -ItemType Directory -Path $appLocal -Force | Out-Null
            }
            $appLocalUnix = $appLocal.Replace('\', '/')
            $batchLines.Add("lcd `"$appLocalUnix`"")
            $batchLines.Add("cd $appRemote")
            $batchLines.Add('-get -p *')
        }
        if ($fetchServer) {
            if (-not $DryRun) {
                New-Item -ItemType Directory -Path $serverLocal -Force | Out-Null
            }
            $serverLocalUnix = $serverLocal.Replace('\', '/')
            $batchLines.Add("lcd `"$serverLocalUnix`"")
            $batchLines.Add("cd $ServerLogDir")
            $batchLines.Add('-get -p *')
        }
        Write-Utf8NoBom -Path $batchFile -Content (($batchLines -join "`n") + "`n")

        Write-Step "SFTP-Log-Download (${LogsScope}): ${User}@${HostName}:${Port}"
        if ($fetchApp) {
            Write-Host "    App-Logs    : $appRemote -> $appLocal"
        }
        if ($fetchServer) {
            Write-Host "    Server-Logs : $ServerLogDir -> $serverLocal"
        }

        if ($DryRun) {
            Write-WarnLine 'DRY-RUN aktiv – kein Server-Zugriff. Generierter SFTP-Batch:'
            Get-Content -LiteralPath $batchFile
            exit 0
        }

        $dlCode = Invoke-SftpBatch -BatchFile $batchFile -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
        if ($dlCode -ne 0) {
            Fail-Deploy "SFTP-Log-Download fehlgeschlagen (Exit-Code $dlCode)."
        }

        if ($fetchApp) {
            $appFiles = @(Get-ChildItem -LiteralPath $appLocal -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
            Write-Pass "App-Logs synchronisiert ($($appFiles.Count) Datei(en) in $appLocal):"
            foreach ($f in $appFiles) {
                Write-Host ("    {0,-32} {1,10} B  {2}" -f $f.Name, $f.Length, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        }
        if ($fetchServer) {
            $srvFiles = @(Get-ChildItem -LiteralPath $serverLocal -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
            Write-Pass "Server-Logs synchronisiert ($($srvFiles.Count) Datei(en) in $serverLocal):"
            foreach ($f in $srvFiles) {
                Write-Host ("    {0,-32} {1,10} B  {2}" -f $f.Name, $f.Length, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        }
        exit 0
    }

    # ==========================================================================
    # MODUS E: WEBSPACE-WIPE / WERKSZUSTAND (-WipeRemote, E-015)
    # ==========================================================================
    if ($WipeRemote) {
        Write-Step "Webspace-Wipe / Werkszustand: ${User}@${HostName}:${Port} ($RemoteDir)"

        if ($DryRun) {
            Write-WarnLine 'DRY-RUN aktiv – kein Server-Zugriff. Geplanter Ablauf:'
            Write-Host "    1. Rekursives SFTP-Inventar (ls -la) von $RemoteDir (max. Tiefe 20, inkl. Dotfiles, ohne Symlink-Verfolgung)"
            Write-Host '    2. Installations-Marker-Prüfung (mind. eine Datei aus: config/bootstrap.php, public/index.php, composer.json, var/.deployed-release.json)'
            Write-Host "    3. Warnung zur manuellen Sicherung von config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/* & var/deploy-backups/* + Quittierung 'WIPE'"
            if ($WithDbReset) {
                Write-Host "    4. Vorab-DB-Vollreset (force-reset-db) via https://${PingHost}/cron/deploy-db (solange die App noch online ist)"
                Write-Host "    5. Bottom-Up SFTP-Löschung aller Dateien (-rm) und Unterordner (-rmdir); $RemoteDir bleibt leer bestehen"
                Write-Host "    6. Post-Wipe-Prüfung (ls -la auf $RemoteDir)"
            } else {
                Write-Host "    4. Bottom-Up SFTP-Löschung aller Dateien (-rm) und Unterordner (-rmdir); $RemoteDir bleibt leer bestehen"
                Write-Host "    5. Post-Wipe-Prüfung (ls -la auf $RemoteDir)"
            }
            exit 0
        }

        $allFiles = New-Object 'System.Collections.Generic.List[string]'
        $allDirs = New-Object 'System.Collections.Generic.List[string]'
        $queue = New-Object 'System.Collections.Generic.List[string]'
        $queue.Add('')

        $lsBatch = Join-Path $tmpWorkDir 'wipe-ls.sftp'
        $lsOut = Join-Path $tmpWorkDir 'wipe-ls.out'
        $deleteBatch = Join-Path $tmpWorkDir 'wipe-delete.sftp'

        Write-Step "Erstelle rekursives SFTP-Inventar von $RemoteDir ..."
        $depth = 0
        $maxDepth = 20
        $lsPromptRegex = '^sftp>\s+ls -la(?:\s+"([^"]+)"|\s+(\S+))?\s*$'
        $lsEntryRegex = '^([dlcbps-])([rwxstST-]{9})\S*\s+\d+\s+\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+(.+)$'

        while ($queue.Count -gt 0 -and $depth -lt $maxDepth) {
            $depth++
            $batchLines = New-Object 'System.Collections.Generic.List[string]'
            $batchLines.Add("cd $RemoteDir")
            foreach ($dir in $queue) {
                if ([string]::IsNullOrEmpty($dir)) {
                    $batchLines.Add('ls -la')
                } else {
                    $batchLines.Add("ls -la `"$dir`"")
                }
            }
            Write-Utf8NoBom -Path $lsBatch -Content (($batchLines -join "`n") + "`n")

            $lsCode = Invoke-SftpBatch -BatchFile $lsBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile -OutputFile $lsOut
            if ($lsCode -ne 0) {
                Fail-Deploy "SFTP-Inventar fehlgeschlagen (Tiefe $depth). Prüfe ob '$RemoteDir' existiert."
            }

            $nextQueue = New-Object 'System.Collections.Generic.List[string]'
            $currentDir = ''
            $seenPrompt = $false
            foreach ($rawLine in (Get-Content -LiteralPath $lsOut -Encoding UTF8)) {
                $line = $rawLine.TrimEnd("`r")
                if ($line -match $lsPromptRegex) {
                    if (-not [string]::IsNullOrEmpty($Matches[1])) {
                        $currentDir = $Matches[1]
                    } elseif (-not [string]::IsNullOrEmpty($Matches[2])) {
                        $currentDir = $Matches[2]
                    } else {
                        $currentDir = ''
                    }
                    $seenPrompt = $true
                    continue
                }
                if (-not $seenPrompt) {
                    continue
                }
                if ($line -notmatch $lsEntryRegex) {
                    continue
                }
                $entryType = $Matches[1]
                $entryName = $Matches[3]
                if ($entryType -eq 'l') {
                    $arrowIdx = $entryName.IndexOf(' -> ')
                    if ($arrowIdx -ge 0) {
                        $entryName = $entryName.Substring(0, $arrowIdx)
                    }
                }
                if ($entryName -eq '.' -or $entryName -eq '..' -or [string]::IsNullOrEmpty($entryName)) {
                    continue
                }
                if ($entryName.Contains('/') -or $entryName.Contains('\') -or $entryName.Contains('"') -or $entryName.Contains(';') -or ($entryName -match '[\x00-\x1F\x7F]')) {
                    Fail-Deploy "Unsicherer Remote-Dateiname erkannt: '$entryName'"
                }
                $relPath = if ([string]::IsNullOrEmpty($currentDir)) { $entryName } else { "$currentDir/$entryName" }
                if ($entryType -eq 'd') {
                    $allDirs.Add($relPath)
                    $nextQueue.Add($relPath)
                } else {
                    $allFiles.Add($relPath)
                }
            }
            $queue = $nextQueue
        }

        if ($queue.Count -gt 0) {
            Fail-Deploy "SICHERHEITSSTOPP: Verzeichnistiefe > $maxDepth in '$RemoteDir' überschritten. Abbruch."
        }

        if ($allFiles.Count -eq 0 -and $allDirs.Count -eq 0) {
            Write-Pass "Zielverzeichnis '$RemoteDir' ist bereits leer – nichts zu löschen."
            if ($WithDbReset) {
                Write-WarnLine '-WithDbReset konnte nicht ausgeführt werden, da keine Anwendungsdateien mehr vorhanden sind.'
            }
            exit 0
        }

        # Stufe 1: Installations-Marker-Prüfung
        $markers = @('config/bootstrap.php', 'public/index.php', 'composer.json', 'var/.deployed-release.json')
        $hasMarker = $false
        foreach ($m in $markers) {
            if ($allFiles.Contains($m)) {
                $hasMarker = $true
                break
            }
        }
        if (-not $hasMarker) {
            Fail-Deploy "SICHERHEITSSTOPP: '$RemoteDir' enthält keine bekannte Heartbeat-Monitoring-Datei (config/bootstrap.php, public/index.php, composer.json oder var/.deployed-release.json). Wipe abgebrochen!"
        }

        # Stufe 2: Warnung (inkl. Hinweis auf config/.htaccess) & Quittierung
        Write-Host ''
        Write-WarnLine '============================================================================'
        Write-WarnLine 'ACHTUNG: UNWIDERRUFLICHER WEBSPACE-WIPE (WERKSZUSTAND)'
        Write-WarnLine '============================================================================'
        Write-Host "    Ziel-Server    : ${User}@${HostName}:${Port}"
        Write-Host "    Ziel-Ordner    : $RemoteDir (bleibt danach als leerer Ordner bestehen)"
        Write-Host "    Inventar       : $($allFiles.Count) Datei(en) und $($allDirs.Count) Unterordner werden gelöscht"
        if ($WithDbReset) {
            Write-Host "    Datenbank      : VOLLSTÄNDIGER DB-RESET (-WithDbReset via https://${PingHost}/cron/deploy-db)"
        } else {
            Write-Host '    Datenbank      : unverändert (kein -WithDbReset angegeben)'
        }
        Write-WarnLine 'ACHTUNG: Auch instanz-spezifische Dateien werden UNWIDERRUFLICH mitgelöscht:'
        foreach ($crit in @('config/bootstrap.php', 'config/.htpasswd', 'public/.htaccess', 'var/.deployed-release.json')) {
            if ($allFiles.Contains($crit)) {
                Write-Host "      - $crit (VORHANDEN)"
            }
        }
        Write-Host '      - var/log/* & var/deploy-backups/* (falls vorhanden)'
        Write-WarnLine 'Bitte sichere config/bootstrap.php, public/.htaccess und Logs jetzt manuell, falls noch benötigt!'
        Write-Host ''

        if (-not $YesWipeRemote) {
            $confirmWipe = Read-Host "Zum unwiderruflichen Löschen exakt 'WIPE' eingeben"
            if ($confirmWipe -ne 'WIPE') {
                Fail-Deploy 'Webspace-Wipe abgebrochen (Quittierung nicht erteilt – nichts wurde verändert).'
            }
        }

        if ($WithDbReset) {
            Write-Step 'Führe vorab Datenbank-Vollreset aus (-WithDbReset) ...'
            $prevYesDb = $YesForceResetDb
            $YesForceResetDb = [System.Management.Automation.SwitchParameter]::new($true)
            Invoke-RemoteDbTask -Action 'reset' -ForceReset $true -WorkDir $tmpWorkDir
            $YesForceResetDb = $prevYesDb
        }

        $sortedDirs = @($allDirs | Sort-Object -Property @{ Expression = { ($_.ToCharArray() | Where-Object { $_ -eq '/' }).Count }; Descending = $true }, @{ Expression = { $_ }; Descending = $true })
        $delLines = New-Object 'System.Collections.Generic.List[string]'
        $delLines.Add("cd $RemoteDir")
        foreach ($f in $allFiles) {
            $delLines.Add("-rm `"$f`"")
        }
        foreach ($d in $sortedDirs) {
            $delLines.Add("-rmdir `"$d`"")
        }
        Write-Utf8NoBom -Path $deleteBatch -Content (($delLines -join "`n") + "`n")

        Write-Step "Lösche $($allFiles.Count) Datei(en) und $($allDirs.Count) Unterordner per SFTP ..."
        $delCode = Invoke-SftpBatch -BatchFile $deleteBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile -OutputFile (Join-Path $tmpWorkDir 'wipe-delete.out')
        if ($delCode -ne 0) {
            Fail-Deploy "SFTP-Wipe fehlgeschlagen (Exit-Code $delCode)."
        }

        # Post-Wipe-Prüfung
        $verifyBatch = Join-Path $tmpWorkDir 'wipe-verify.sftp'
        $verifyOut = Join-Path $tmpWorkDir 'wipe-verify.out'
        Write-Utf8NoBom -Path $verifyBatch -Content ("cd $RemoteDir`nls -la`n")
        Invoke-SftpBatch -BatchFile $verifyBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile -OutputFile $verifyOut | Out-Null

        $remaining = 0
        $seenVerify = $false
        foreach ($rawLine in (Get-Content -LiteralPath $verifyOut -Encoding UTF8)) {
            $line = $rawLine.TrimEnd("`r")
            if ($line -match '^sftp>\s+ls -la') {
                $seenVerify = $true
                continue
            }
            if (-not $seenVerify) { continue }
            if ($line -match $lsEntryRegex) {
                $n = $Matches[3]
                if ($n -ne '.' -and $n -ne '..') {
                    $remaining++
                }
            }
        }

        if ($remaining -eq 0) {
            Write-Pass "Webspace-Wipe abgeschlossen: '$RemoteDir' ist jetzt komplett leer (Werkszustand)."
        } else {
            Write-WarnLine "Webspace-Wipe ausgeführt, aber $remaining Eintrag/Einträge verblieben in '$RemoteDir' (z. B. hoster-geschützte Dateien)."
        }
        exit 0
    }

    # ==========================================================================
    # MODUS A: ROLLBACK (Delta- & Full-Swap-kompatibel)
    # ==========================================================================
    if (-not [string]::IsNullOrWhiteSpace($Rollback)) {
        $backupRel = "var/deploy-backups/$Rollback"
        $rolledBackRel = "var/deploy-backups/rolled-back-$timestampUtc"
        $rollbackBatch = Join-Path $tmpWorkDir 'rollback.sftp'
        $localRbManifest = Join-Path $tmpWorkDir 'rollback-manifest.json'
        $localPrevDeployedJson = Join-Path $tmpWorkDir 'previous-deployed-release.json'
        $rollbackMode = 'full'

        if (-not [string]::IsNullOrWhiteSpace($SimulateRollbackManifest)) {
            if (-not (Test-Path -LiteralPath $SimulateRollbackManifest -PathType Leaf)) {
                Fail-Deploy "Simuliertes Rollback-Manifest nicht gefunden: $SimulateRollbackManifest"
            }
            Copy-Item -LiteralPath $SimulateRollbackManifest -Destination $localRbManifest -Force
            if (-not [string]::IsNullOrWhiteSpace($SimulateRemoteJson) -and (Test-Path -LiteralPath $SimulateRemoteJson -PathType Leaf)) {
                Copy-Item -LiteralPath $SimulateRemoteJson -Destination $localPrevDeployedJson -Force
            }
        }
        elseif (-not $DryRun) {
            Write-Step "Prüfe Backup '$backupRel' am Server (Delta- vs. Full-Swap-Rollback)"
            $rbPreBatch = Join-Path $tmpWorkDir 'rollback-preflight.sftp'
            $rbManUnix = $localRbManifest -replace '\\', '/'
            $rbPrevUnix = $localPrevDeployedJson -replace '\\', '/'
            $rbPreLines = @(
                "cd $RemoteDir",
                "ls $backupRel",
                "-get $backupRel/rollback-manifest.json `"$rbManUnix`"",
                "-get $backupRel/previous-deployed-release.json `"$rbPrevUnix`""
            ) -join "`n"
            Write-Utf8NoBom -Path $rbPreBatch -Content ($rbPreLines + "`n")
            $preCode = Invoke-SftpBatch -BatchFile $rbPreBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
            if ($preCode -ne 0) {
                Fail-Deploy "Backup-Verzeichnis '$backupRel' nicht gefunden oder SFTP-Login fehlgeschlagen (Exit $preCode)."
            }
        }

        $rollbackLineList = New-Object System.Collections.Generic.List[string]
        if (Test-Path -LiteralPath $localRbManifest -PathType Leaf) {
            $rbData = Get-Content -LiteralPath $localRbManifest -Raw -Encoding UTF8 | ConvertFrom-Json
            $rbModeVal = if ($null -ne $rbData.PSObject.Properties['mode']) { [string]$rbData.mode } else { 'full' }
            if ($rbModeVal -eq 'delta') {
                $rollbackMode = 'delta'
                [string[]]$rbAdded = @(if ($null -ne $rbData.PSObject.Properties['added'] -and $null -ne $rbData.added) { $rbData.added | ForEach-Object { [string]$_ } })
                [string[]]$rbModified = @(if ($null -ne $rbData.PSObject.Properties['modified'] -and $null -ne $rbData.modified) { $rbData.modified | ForEach-Object { [string]$_ } })
                [string[]]$rbDeleted = @(if ($null -ne $rbData.PSObject.Properties['deleted'] -and $null -ne $rbData.deleted) { $rbData.deleted | ForEach-Object { [string]$_ } })

                foreach ($p in @([string[]]$rbAdded + [string[]]$rbModified + [string[]]$rbDeleted)) {
                    if (-not (Test-SafeDeployRelPath -RelPath $p)) {
                        Fail-Deploy "Unsicherer Pfad im Rollback-Manifest abgelehnt: $p"
                    }
                }

                $rollbackLineList.Add("cd $RemoteDir")
                $rollbackLineList.Add("ls $backupRel")
                $rollbackLineList.Add("mkdir $rolledBackRel")

                [string[]]$liveToArchive = @(([string[]]$rbAdded + [string[]]$rbModified) | Sort-Object -Unique)
                foreach ($d in @(Get-ParentDirsAsc -RelPaths $liveToArchive)) {
                    $rollbackLineList.Add("-mkdir $rolledBackRel/$d")
                }
                foreach ($rel in $liveToArchive) {
                    $rollbackLineList.Add("-rename $rel $rolledBackRel/$rel")
                }

                [string[]]$restoreToLive = @(([string[]]$rbModified + [string[]]$rbDeleted) | Sort-Object -Unique)
                foreach ($d in @(Get-ParentDirsAsc -RelPaths $restoreToLive)) {
                    $rollbackLineList.Add("-mkdir $d")
                }
                foreach ($rel in $restoreToLive) {
                    $rollbackLineList.Add("rename $backupRel/$rel $rel")
                }

                $rollbackLineList.Add("-rename var/cache/twig $rolledBackRel/cache-twig")
                $rollbackLineList.Add("-rename var/cache/doctrine $rolledBackRel/cache-doctrine")
                if (Test-Path -LiteralPath $localPrevDeployedJson -PathType Leaf) {
                    $prevJsonUnix = $localPrevDeployedJson -replace '\\', '/'
                    $rollbackLineList.Add("put `"$prevJsonUnix`" var/.deployed-release.json")
                }
            }
        }

        if ($rollbackMode -ne 'delta') {
            foreach ($line in @(
                "cd $RemoteDir",
                "ls $backupRel",
                "mkdir $rolledBackRel",
                "mkdir $rolledBackRel/config",
                "mkdir $rolledBackRel/public",
                "mkdir $rolledBackRel/bin",
                "mkdir $rolledBackRel/docs",
                "-rename src $rolledBackRel/src",
                "-rename vendor $rolledBackRel/vendor",
                "-rename templates $rolledBackRel/templates",
                "-rename resources $rolledBackRel/resources",
                "-rename migrations $rolledBackRel/migrations",
                "-rename config/htaccess $rolledBackRel/config/htaccess",
                "-rename public/assets $rolledBackRel/public/assets",
                "-rename public/index.php $rolledBackRel/public/index.php",
                "-rename bin/doctrine $rolledBackRel/bin/doctrine",
                "-rename composer.json $rolledBackRel/composer.json",
                "-rename composer.lock $rolledBackRel/composer.lock",
                "-rename config/routes.php $rolledBackRel/config/routes.php",
                "-rename config/bootstrap.example.php $rolledBackRel/config/bootstrap.example.php",
                "-rename docs/sbom.cdx.json $rolledBackRel/docs/sbom.cdx.json",
                "-rename var/cache/twig $rolledBackRel/cache-twig",
                "-rename var/cache/doctrine $rolledBackRel/cache-doctrine",
                "rename $backupRel/src src",
                "rename $backupRel/vendor vendor",
                "rename $backupRel/templates templates",
                "rename $backupRel/resources resources",
                "rename $backupRel/migrations migrations",
                "rename $backupRel/config/htaccess config/htaccess",
                "rename $backupRel/public/assets public/assets",
                "rename $backupRel/public/index.php public/index.php",
                "rename $backupRel/bin/doctrine bin/doctrine",
                "rename $backupRel/composer.json composer.json",
                "rename $backupRel/composer.lock composer.lock",
                "rename $backupRel/config/routes.php config/routes.php",
                "rename $backupRel/config/bootstrap.example.php config/bootstrap.example.php",
                "rename $backupRel/docs/sbom.cdx.json docs/sbom.cdx.json"
            )) {
                $rollbackLineList.Add($line)
            }
            if (Test-Path -LiteralPath $localPrevDeployedJson -PathType Leaf) {
                $prevJsonUnix = $localPrevDeployedJson -replace '\\', '/'
                $rollbackLineList.Add("put `"$prevJsonUnix`" var/.deployed-release.json")
            }
        }

        $rollbackLines = $rollbackLineList -join "`n"
        Write-Utf8NoBom -Path $rollbackBatch -Content ($rollbackLines + "`n")

        Write-Step "Rollback vorbereitet ($rollbackMode): $backupRel -> Live (${User}@${HostName}:${RemoteDir})"
        Write-Pass 'Geschützt (unangetastet): config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*'

        if ($DryRun) {
            Write-WarnLine 'DRY-RUN aktiv – es werden KEINE Änderungen am Server ausgeführt.'
            Write-Host ''
            Write-Host "--- Geplanter SFTP-Rollback-Batch ($rollbackMode) ---"
            Write-Host $rollbackLines
            exit 0
        }

        $code = Invoke-SftpBatch -BatchFile $rollbackBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
        if ($code -ne 0) {
            Fail-Deploy "SFTP-Rollback fehlgeschlagen (Exit $code)."
        }
        Write-Pass "Rollback ($rollbackMode) auf '$Rollback' abgeschlossen. Vorheriger Stand gesichert in $rolledBackRel."
        exit 0
    }

    # ==========================================================================
    # MODUS A2: ERST-DEPLOYMENT (-Initial)
    # ==========================================================================
    if ($Initial) {
        $initVersion = ''
        $initGitSha = 'external'

        if ([string]::IsNullOrWhiteSpace($ReleaseDir)) {
            if ($WithChecks) {
                $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
                if ($null -eq $wslCmd) {
                    Fail-Deploy '-WithChecks benötigt WSL mit PHP/Composer.'
                }
                Write-Step 'Führe Qualitätsprüfungen aus (`wsl composer check`)'
                & wsl.exe composer check
                if ($LASTEXITCODE -ne 0) {
                    Fail-Deploy "composer check fehlgeschlagen (Exit $LASTEXITCODE)."
                }
                Write-Pass 'composer check bestanden.'
            }

            $buildOutDir = Join-Path $tmpWorkDir 'build-out'
            New-Item -ItemType Directory -Path $buildOutDir -Force | Out-Null
            Write-Step 'Erstelle Produktions-Release über scripts/build-release.ps1'
            $buildParams = @{ OutputRoot = $buildOutDir }
            if (-not [string]::IsNullOrWhiteSpace($Version)) { $buildParams['Version'] = $Version }
            if ($SkipAudit) { $buildParams['SkipAudit'] = $true }
            & (Join-Path $scriptDir 'build-release.ps1') @buildParams

            $manifestFile = Get-ChildItem -LiteralPath $buildOutDir -Filter 'heartbeat-monitoring-*.manifest.json' | Select-Object -First 1
            if ($null -eq $manifestFile) { Fail-Deploy 'Build-Manifest nicht gefunden.' }
            $manifestData = Get-Content -LiteralPath $manifestFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            $initVersion = [string]$manifestData.version
            $initGitSha = [string]$manifestData.git_commit
            $ReleaseDir = Join-Path $buildOutDir ([string]$manifestData.release_name)
        }
        else {
            if (-not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
                Fail-Deploy "Release-Verzeichnis nicht gefunden: $ReleaseDir"
            }
            $ReleaseDir = (Resolve-Path -LiteralPath $ReleaseDir).Path
            $leaf = Split-Path -Path $ReleaseDir -Leaf
            $initVersion = if (-not [string]::IsNullOrWhiteSpace($Version)) { $Version } else { $leaf -replace '^heartbeat-monitoring-', '' }
        }

        # Optional 2-Subdomain public/.htaccess generieren
        $publicHtaccessSrc = Join-Path $ReleaseDir 'public\.htaccess'
        $htaccessMode = 'default-from-release'
        if (-not [string]::IsNullOrWhiteSpace($UiHost) -and -not [string]::IsNullOrWhiteSpace($PingHost)) {
            $htTemplate = Join-Path $ReleaseDir 'config\htaccess\two-subdomain-shared-docroot.htaccess.example'
            if (-not (Test-Path -LiteralPath $htTemplate -PathType Leaf)) {
                Fail-Deploy "2-Subdomain-Vorlage fehlt im Release: $htTemplate"
            }
            $tplContent = Get-Content -LiteralPath $htTemplate -Raw -Encoding UTF8
            $uiRegex = $UiHost.Replace('.', '\.')
            $pingRegex = $PingHost.Replace('.', '\.')
            $genContent = $tplContent.
                Replace('ops-example\.deinedomain\.at', $uiRegex).
                Replace('ops-example.deinedomain.at', $UiHost).
                Replace('hb\.deinedomain\.at', $pingRegex).
                Replace('hb.deinedomain.at', $PingHost).
                Replace('/home/.sites/DEINE_SITE/heartbeat-monitoring', $RemoteDir)
            $publicHtaccessSrc = Join-Path $tmpWorkDir 'generated-public.htaccess'
            Write-Utf8NoBom -Path $publicHtaccessSrc -Content $genContent
            $htaccessMode = "generated-2-subdomain ($UiHost / $PingHost)"
            Write-Pass "2-Subdomain public/.htaccess aus Vorlage generiert ($UiHost / $PingHost)."
        }

        # Initiales var/.deployed-release.json (inkl. SHA-256-Dateimanifest für künftige Delta-Updates)
        $initMigrations = [ordered]@{}
        foreach ($mf in (Get-ChildItem -LiteralPath (Join-Path $ReleaseDir 'migrations') -Filter '*.php' -File | Sort-Object -Property Name)) {
            $initMigrations[$mf.Name] = (Get-FileHash -LiteralPath $mf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $initSwapDirs = @('src', 'vendor', 'templates', 'resources', 'migrations', 'config/htaccess', 'public/assets')
        $initFileHashes = Get-DeployFileHashes -BaseDir $ReleaseDir -Dirs $initSwapDirs -SingleFiles $script:AllowedSingleFiles
        $initMetaObj = [ordered]@{
            schema_version  = 2
            version         = $initVersion
            git_commit      = $initGitSha
            deployed_at_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            deploy_mode     = 'initial'
            previous_backup = $null
            migrations      = $initMigrations
            files           = $initFileHashes
        }
        $initMetaJson = ($initMetaObj | ConvertTo-Json -Depth 5) + "`n"
        $initDeployedJson = Join-Path $tmpWorkDir 'deployed-release.json'
        Write-Utf8NoBom -Path $initDeployedJson -Content $initMetaJson

        # Strenger Pre-Flight-Check: Ziel darf KEINE bestehende Installation enthalten
        if (-not $DryRun) {
            Write-Step "Prüfe, dass Zielverzeichnis '$RemoteDir' noch keine bestehende Installation enthält"
            $checkDir = Join-Path $tmpWorkDir 'initial-check'
            New-Item -ItemType Directory -Path $checkDir -Force | Out-Null
            $cUnix = $checkDir -replace '\\', '/'
            $initPreflightBatch = Join-Path $tmpWorkDir 'initial-preflight.sftp'
            $initPreflightLines = @(
                'pwd',
                "-cd $RemoteDir",
                "-get config/bootstrap.php `"$cUnix/exists_bootstrap`"",
                "-get var/.deployed-release.json `"$cUnix/exists_deployed`"",
                "-get public/index.php `"$cUnix/exists_index`""
            ) -join "`n"
            Write-Utf8NoBom -Path $initPreflightBatch -Content ($initPreflightLines + "`n")

            $pfCode = Invoke-SftpBatch -BatchFile $initPreflightBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
            if ($pfCode -ne 0) {
                Fail-Deploy "SFTP-Verbindung fehlgeschlagen (Exit $pfCode)."
            }
            $markers = @(
                @{ Local = (Join-Path $checkDir 'exists_bootstrap'); Remote = 'config/bootstrap.php' },
                @{ Local = (Join-Path $checkDir 'exists_deployed');  Remote = 'var/.deployed-release.json' },
                @{ Local = (Join-Path $checkDir 'exists_index');     Remote = 'public/index.php' }
            )
            foreach ($m in $markers) {
                if (Test-Path -LiteralPath $m.Local -PathType Leaf) {
                    Fail-Deploy "SICHERHEITSSTOPP (-Initial): '$RemoteDir/$($m.Remote)' existiert bereits! Für laufende Instanzen bitte den normalen Update-Modus (ohne -Initial) verwenden."
                }
            }
            Write-Pass 'Zielverzeichnis ist frei von bestehender Installation.'
        }

        $rUnix = $ReleaseDir -replace '\\', '/'
        $htUnix = $publicHtaccessSrc -replace '\\', '/'
        $djUnix = $initDeployedJson -replace '\\', '/'
        $initUploadBatch = Join-Path $tmpWorkDir 'initial-upload.sftp'
        $initUploadLines = @(
            "-mkdir $RemoteDir",
            "cd $RemoteDir",
            '-mkdir bin',
            '-mkdir config',
            '-mkdir docs',
            '-mkdir public',
            '-mkdir var',
            '-mkdir var/cache',
            '-mkdir var/log',
            '-mkdir var/deploy-staging',
            '-mkdir var/deploy-backups',
            "put -r `"$rUnix/src`"",
            "put -r `"$rUnix/vendor`"",
            "put -r `"$rUnix/templates`"",
            "put -r `"$rUnix/resources`"",
            "put -r `"$rUnix/migrations`"",
            "put `"$rUnix/composer.json`" composer.json",
            "put `"$rUnix/composer.lock`" composer.lock",
            'cd bin',
            "put `"$rUnix/bin/doctrine`" doctrine",
            'cd ../config',
            "put -r `"$rUnix/config/htaccess`"",
            "put `"$rUnix/config/.htaccess`" .htaccess",
            "put `"$rUnix/config/routes.php`" routes.php",
            "put `"$rUnix/config/bootstrap.example.php`" bootstrap.example.php",
            'cd ../docs',
            "put `"$rUnix/docs/sbom.cdx.json`" sbom.cdx.json",
            'cd ../public',
            "put -r `"$rUnix/public/assets`"",
            "put `"$rUnix/public/index.php`" index.php",
            "put `"$htUnix`" .htaccess",
            'cd ../var',
            "put `"$rUnix/var/.htaccess`" .htaccess",
            "put `"$rUnix/var/cache/.gitkeep`" cache/.gitkeep",
            "put `"$rUnix/var/log/.gitkeep`" log/.gitkeep",
            "put `"$djUnix`" .deployed-release.json",
            'cd ..',
            '-chmod 750 var/cache',
            '-chmod 750 var/log'
        ) -join "`n"
        Write-Utf8NoBom -Path $initUploadBatch -Content ($initUploadLines + "`n")

        if ($DryRun) {
            Write-WarnLine 'DRY-RUN (-Initial) aktiv – es werden KEINE Daten hochgeladen oder am Server verändert.'
            Write-Host ''
            Write-Host '=== DRY-RUN Erst-Deployment Zusammenfassung ==='
            Write-Host "  Ziel-Server     : ${User}@${HostName}:${Port}"
            Write-Host "  Remote-Ordner   : $RemoteDir"
            Write-Host "  Version         : $initVersion (Commit: $initGitSha)"
            Write-Host "  public/.htaccess: $htaccessMode"
            Write-Host ''
            Write-Host '--- Geplanter Initial-Upload-Batch ---'
            Write-Host $initUploadLines
            Write-Host ''
            Write-Host '--- Initiales var/.deployed-release.json (Zusammenfassung) ---'
            Write-Host (Format-ManifestSummary -MetaObj $initMetaObj)
            exit 0
        }

        Write-Step "Lade vollständiges Produktions-Release nach $RemoteDir hoch..."
        $upCode = Invoke-SftpBatch -BatchFile $initUploadBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
        if ($upCode -ne 0) {
            Fail-Deploy "Initialer SFTP-Upload fehlgeschlagen (Exit $upCode)."
        }
        Write-Pass "Erst-Deployment von '$initVersion' abgeschlossen!"
        Write-Host ''
        Write-Host 'Nächste manuelle Schritte auf dem Server (einmalig):' -ForegroundColor Green
        Write-Host '  1. config/bootstrap.php aus config/bootstrap.example.php anlegen (DB-Daten + 256-Bit-Master-Key) und chmod 600 setzen.'
        if ([string]::IsNullOrWhiteSpace($UiHost)) {
            Write-Host '  2. public/.htaccess aus config/htaccess/two-subdomain-shared-docroot.htaccess.example an deine 2 Subdomains anpassen.'
            Write-Host '  3. Im Browser https://<deine-ui-subdomain>/setup aufrufen und Ersteinrichtung abschließen.'
        }
        else {
            Write-Host "  2. public/.htaccess wurde bereits für $UiHost / $PingHost erzeugt (optional .htpasswd-Block aktivieren)."
            Write-Host "  3. Im Browser https://$UiHost/setup aufrufen und Ersteinrichtung abschließen."
        }
        exit 0
    }

    # ==========================================================================
    # MODUS B: PRODUKTIONS-UPDATE (SFTP-STAGING-SWAP)
    # ==========================================================================
    $deployVersion = ''
    $deployGitSha = 'external'

    if ([string]::IsNullOrWhiteSpace($ReleaseDir)) {
        if ($WithChecks) {
            $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
            if ($null -eq $wslCmd) {
                Fail-Deploy '-WithChecks benötigt WSL mit PHP/Composer.'
            }
            Write-Step 'Führe Qualitätsprüfungen aus (`wsl composer check`)'
            & wsl.exe composer check
            if ($LASTEXITCODE -ne 0) {
                Fail-Deploy "composer check fehlgeschlagen (Exit $LASTEXITCODE)."
            }
            Write-Pass 'composer check bestanden.'
        }

        $buildOutDir = Join-Path $tmpWorkDir 'build-out'
        New-Item -ItemType Directory -Path $buildOutDir -Force | Out-Null

        Write-Step 'Erstelle Produktions-Release über scripts/build-release.ps1'
        $buildParams = @{ OutputRoot = $buildOutDir }
        if (-not [string]::IsNullOrWhiteSpace($Version)) {
            $buildParams['Version'] = $Version
        }
        if ($SkipAudit) {
            $buildParams['SkipAudit'] = $true
        }
        & (Join-Path $scriptDir 'build-release.ps1') @buildParams

        $manifestFile = Get-ChildItem -LiteralPath $buildOutDir -Filter 'heartbeat-monitoring-*.manifest.json' | Select-Object -First 1
        if ($null -eq $manifestFile) {
            Fail-Deploy 'Build-Manifest nicht gefunden.'
        }
        $manifestData = Get-Content -LiteralPath $manifestFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $deployVersion = [string]$manifestData.version
        $deployGitSha = [string]$manifestData.git_commit
        $ReleaseDir = Join-Path $buildOutDir ([string]$manifestData.release_name)
    }
    else {
        if (-not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
            Fail-Deploy "Release-Verzeichnis nicht gefunden: $ReleaseDir"
        }
        $ReleaseDir = (Resolve-Path -LiteralPath $ReleaseDir).Path
        $leaf = Split-Path -Path $ReleaseDir -Leaf
        $deployVersion = if (-not [string]::IsNullOrWhiteSpace($Version)) { $Version } else { $leaf -replace '^heartbeat-monitoring-', '' }
    }

    if ($deployVersion -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        Fail-Deploy "Ungültige Release-Version '$deployVersion'."
    }

    # 2. Geschützten Update-Payload zusammenstellen (EXPLICIT OHNE public/.htaccess & instanz-spezifische Dateien!)
    $payloadDir = Join-Path $tmpWorkDir 'payload'
    New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null

    Write-Step 'Erstelle geschützten Update-Payload (ohne config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log)'

    $swapDirs = @('src', 'vendor', 'templates', 'resources', 'migrations', 'config/htaccess', 'public/assets')
    $swapFiles = @(
        'public/index.php',
        'bin/doctrine',
        'composer.json',
        'composer.lock',
        'config/routes.php',
        'config/bootstrap.example.php',
        'docs/sbom.cdx.json'
    )

    foreach ($relDir in $swapDirs) {
        Copy-TreeStrict -SourceDir (Join-Path $ReleaseDir ($relDir -replace '/', '\')) -TargetDir (Join-Path $payloadDir ($relDir -replace '/', '\'))
    }
    foreach ($relFile in $swapFiles) {
        $srcFile = Join-Path $ReleaseDir ($relFile -replace '/', '\')
        if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) {
            Fail-Deploy "Pflichtdatei fehlt im Release: $relFile"
        }
        $dstFile = Join-Path $payloadDir ($relFile -replace '/', '\')
        $dstParent = Split-Path -Path $dstFile -Parent
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
    }

    # Defense-in-Depth: geschützte Pfade dürfen im Update-Payload niemals vorkommen
    foreach ($protected in @('config/bootstrap.php', 'config/.htpasswd', 'public/.htaccess', 'var/log', 'var/cache')) {
        if (Test-Path -LiteralPath (Join-Path $payloadDir ($protected -replace '/', '\'))) {
            Fail-Deploy "SICHERHEITSSTOPP: Geschützter Pfad '$protected' im Update-Payload gefunden!"
        }
    }
    Write-Pass 'Update-Payload verifiziert: alle instanz-spezifischen Dateien bleiben unangetastet.'

    # 3. Lokale Migrations- & SHA-256-Dateihashes berechnen & var/.deployed-release.json erzeugen
    $stageName = "stage-$timestampUtc-$deployVersion"
    $prevName = "prev-$timestampUtc-$deployVersion"
    $stageRel = "var/deploy-staging/$stageName"
    $prevRel = "var/deploy-backups/$prevName"
    $newDeployedJson = Join-Path $tmpWorkDir 'deployed-release.json'

    $localMigrations = [ordered]@{}
    $migFiles = Get-ChildItem -LiteralPath (Join-Path $payloadDir 'migrations') -Filter '*.php' -File | Sort-Object -Property Name
    foreach ($mf in $migFiles) {
        $localMigrations[$mf.Name] = (Get-FileHash -LiteralPath $mf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    $localFiles = Get-DeployFileHashes -BaseDir $payloadDir -Dirs $swapDirs -SingleFiles $swapFiles
    $deployedAtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    $metaObj = [ordered]@{
        schema_version  = 2
        version         = $deployVersion
        git_commit      = $deployGitSha
        deployed_at_utc = $deployedAtUtc
        deploy_mode     = 'full'
        previous_backup = $prevName
        migrations      = $localMigrations
        files           = $localFiles
    }
    $metaJsonText = ($metaObj | ConvertTo-Json -Depth 5) + "`n"
    Write-Utf8NoBom -Path $newDeployedJson -Content $metaJsonText

    # 4. Pre-Flight-Check am Server
    $remoteDeployedJson = Join-Path $tmpWorkDir 'remote-deployed-release.json'
    if (-not [string]::IsNullOrWhiteSpace($SimulateRemoteJson)) {
        if (-not (Test-Path -LiteralPath $SimulateRemoteJson -PathType Leaf)) {
            Fail-Deploy "Simulierte Remote-JSON nicht gefunden: $SimulateRemoteJson"
        }
        Copy-Item -LiteralPath $SimulateRemoteJson -Destination $remoteDeployedJson -Force
    }
    elseif (-not $DryRun) {
        Write-Step 'Prüfe Zielinstallation am Server (config/bootstrap.php & var/.deployed-release.json)'
        $preflightBatch = Join-Path $tmpWorkDir 'preflight.sftp'
        $remoteDeployedSftp = $remoteDeployedJson -replace '\\', '/'
        $preflightLines = @(
            "cd $RemoteDir",
            'ls config/bootstrap.php',
            "-get var/.deployed-release.json `"$remoteDeployedSftp`""
        ) -join "`n"
        Write-Utf8NoBom -Path $preflightBatch -Content ($preflightLines + "`n")

        $code = Invoke-SftpBatch -BatchFile $preflightBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
        if ($code -ne 0) {
            Fail-Deploy "Pre-Flight fehlgeschlagen: '$RemoteDir/config/bootstrap.php' existiert nicht oder SFTP-Login fehlgeschlagen."
        }
        Write-Pass 'Bestehende Produktionsinstallation erkannt (config/bootstrap.php vorhanden).'
    }

    # 5. Migrations-Schutz (Breaking-Change-Check)
    if (Test-Path -LiteralPath $remoteDeployedJson -PathType Leaf) {
        Write-Step 'Vergleiche Datenbank-Migrationen gegen produktiven Stand (var/.deployed-release.json)'
        $remoteData = Get-Content -LiteralPath $remoteDeployedJson -Raw -Encoding UTF8 | ConvertFrom-Json
        $remoteMigs = @{}
        if ($null -ne $remoteData.PSObject.Properties['migrations'] -and $null -ne $remoteData.migrations) {
            foreach ($prop in $remoteData.migrations.PSObject.Properties) {
                $remoteMigs[$prop.Name] = [string]$prop.Value
            }
        }

        $changes = New-Object System.Collections.Generic.List[string]
        foreach ($name in $localMigrations.Keys) {
            if (-not $remoteMigs.ContainsKey($name)) {
                $changes.Add("NEU: $name")
            }
            elseif ($remoteMigs[$name] -ne $localMigrations[$name]) {
                $changes.Add("GEAENDERT: $name")
            }
        }
        foreach ($name in $remoteMigs.Keys) {
            if (-not $localMigrations.Contains($name)) {
                $changes.Add("ENTFERNT: $name")
            }
        }

        if ($changes.Count -gt 0) {
            foreach ($c in $changes) {
                Write-Host "  - $c" -ForegroundColor Yellow
            }
            if ($AllowMigrations) {
                Write-WarnLine 'Migrations-Änderungen erkannt, aber per -AllowMigrations explizit freigegeben.'
            }
            else {
                Fail-Deploy 'ABBRUCH (Breaking-Change-Schutz): Neue/geänderte DB-Migrationen erkannt! Bitte zuerst .hbbak-Backup erstellen und ggf. mit -AllowMigrations erneut ausführen.' -ExitCode 2
            }
        }
        else {
            Write-Pass 'Keine Datenbank-Migrations-Änderungen erkannt – sicheres Code-/Paket-Update.'
        }
    }
    else {
        Write-WarnLine 'Keine vorherige var/.deployed-release.json gefunden (erstmaliges skriptgestütztes Update).'
    }

    # 6. Deploy-Modus bestimmen (Delta vs. No-Op vs. Full-Swap) & SFTP-Batches generieren
    $pUnix = $payloadDir -replace '\\', '/'
    $newJsonUnix = $newDeployedJson -replace '\\', '/'
    $uploadBatch = Join-Path $tmpWorkDir 'upload.sftp'
    $swapBatch = Join-Path $tmpWorkDir 'swap.sftp'
    $rollbackManifestFile = Join-Path $tmpWorkDir 'rollback-manifest.json'

    $deployMode = 'full'
    $deltaReason = 'no_remote_manifest'
    $addedFiles = New-Object System.Collections.Generic.List[string]
    $modifiedFiles = New-Object System.Collections.Generic.List[string]
    $deletedFiles = New-Object System.Collections.Generic.List[string]
    $unchangedCount = 0
    $remoteVersionLabel = 'unknown'

    if ($Full) {
        $deployMode = 'full'
        $deltaReason = 'forced_full'
    }
    elseif (Test-Path -LiteralPath $remoteDeployedJson -PathType Leaf) {
        $remoteObj = Get-Content -LiteralPath $remoteDeployedJson -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $remoteObj.PSObject.Properties['version'] -and -not [string]::IsNullOrWhiteSpace([string]$remoteObj.version)) {
            $remoteVersionLabel = [string]$remoteObj.version
        }
        $remoteFiles = @{}
        if ($null -ne $remoteObj.PSObject.Properties['files'] -and $null -ne $remoteObj.files) {
            foreach ($prop in $remoteObj.files.PSObject.Properties) {
                $remoteFiles[$prop.Name] = [string]$prop.Value
            }
        }

        if ($remoteFiles.Count -eq 0) {
            $deployMode = 'full'
            $deltaReason = 'no_baseline_files'
        }
        else {
            foreach ($rel in $localFiles.Keys) {
                if (-not (Test-SafeDeployRelPath -RelPath $rel)) {
                    Fail-Deploy "Unsicherer lokaler Dateipfad: $rel"
                }
                if (-not $remoteFiles.ContainsKey($rel)) {
                    $addedFiles.Add($rel)
                }
                elseif ($remoteFiles[$rel] -ne $localFiles[$rel]) {
                    $modifiedFiles.Add($rel)
                }
                else {
                    $unchangedCount++
                }
            }
            foreach ($rel in $remoteFiles.Keys) {
                if (-not (Test-SafeDeployRelPath -RelPath $rel)) {
                    Fail-Deploy "Unsicherer Remote-Dateipfad in var/.deployed-release.json: $rel"
                }
                if (-not $localFiles.Contains($rel)) {
                    $deletedFiles.Add($rel)
                }
            }

            [string[]]$addedArr = @($addedFiles | Sort-Object)
            [string[]]$modifiedArr = @($modifiedFiles | Sort-Object)
            [string[]]$deletedArr = @($deletedFiles | Sort-Object)
            $totalChanges = $addedArr.Count + $modifiedArr.Count + $deletedArr.Count

            if ($totalChanges -eq 0) {
                Write-Pass 'Keine geänderten Dateien gegenüber dem produktiven Stand erkannt (0 Änderungen) – Upload übersprungen.'
                Write-Host '  Hinweis: Für einen erzwungenen Voll-Upload bitte -Full verwenden.'
                exit 0
            }
            elseif ($totalChanges -gt $script:DeltaMaxFiles) {
                $deployMode = 'full'
                $deltaReason = 'threshold_exceeded'
            }
            else {
                $deployMode = 'delta'
                $deltaReason = 'delta_active'
                $metaObj['deploy_mode'] = 'delta'
                $metaJsonText = ($metaObj | ConvertTo-Json -Depth 5) + "`n"
                Write-Utf8NoBom -Path $newDeployedJson -Content $metaJsonText

                $rbManifestObj = [ordered]@{
                    schema_version   = 1
                    mode             = 'delta'
                    version          = $deployVersion
                    previous_version = $remoteVersionLabel
                    created_at_utc   = $deployedAtUtc
                    added            = $addedArr
                    modified         = $modifiedArr
                    deleted          = $deletedArr
                }
                Write-Utf8NoBom -Path $rollbackManifestFile -Content (($rbManifestObj | ConvertTo-Json -Depth 5) + "`n")

                [string[]]$toUpload = @(([string[]]$addedArr + [string[]]$modifiedArr) | Sort-Object)
                [string[]]$toBackup = @(([string[]]$modifiedArr + [string[]]$deletedArr) | Sort-Object)

                $upList = New-Object System.Collections.Generic.List[string]
                $upList.Add("cd $RemoteDir")
                $upList.Add('-mkdir var/deploy-staging')
                $upList.Add('-mkdir var/deploy-backups')
                $upList.Add("mkdir $stageRel")
                foreach ($d in @(Get-ParentDirsAsc -RelPaths $toUpload)) {
                    $upList.Add("-mkdir $stageRel/$d")
                }
                foreach ($rel in $toUpload) {
                    $upList.Add("put `"$pUnix/$rel`" $stageRel/$rel")
                }
                $uploadLines = $upList -join "`n"

                $swList = New-Object System.Collections.Generic.List[string]
                $swList.Add("cd $RemoteDir")
                $swList.Add("mkdir $prevRel")
                foreach ($d in @(Get-ParentDirsAsc -RelPaths $toBackup)) {
                    $swList.Add("-mkdir $prevRel/$d")
                }
                foreach ($rel in $toBackup) {
                    $swList.Add("-rename $rel $prevRel/$rel")
                }
                foreach ($d in @(Get-ParentDirsAsc -RelPaths $addedArr)) {
                    $swList.Add("-mkdir $d")
                }
                foreach ($rel in $toUpload) {
                    $swList.Add("rename $stageRel/$rel $rel")
                }
                foreach ($d in @(Get-ParentDirsDesc -RelPaths $toUpload)) {
                    $swList.Add("-rmdir $stageRel/$d")
                }
                $swList.Add("-rmdir $stageRel")
                foreach ($d in @(Get-ParentDirsDesc -RelPaths $deletedArr)) {
                    if ($script:TopProtectedDirs -notcontains $d) {
                        $swList.Add("-rmdir $d")
                    }
                }
                $swList.Add("-rename var/cache/twig $prevRel/cache-twig")
                $swList.Add("-rename var/cache/doctrine $prevRel/cache-doctrine")
                $rbManUnix = $rollbackManifestFile -replace '\\', '/'
                $remJsonUnix = $remoteDeployedJson -replace '\\', '/'
                $swList.Add("put `"$rbManUnix`" $prevRel/rollback-manifest.json")
                $swList.Add("put `"$remJsonUnix`" $prevRel/previous-deployed-release.json")
                $swList.Add("put `"$newJsonUnix`" var/.deployed-release.json")
                $swapLines = $swList -join "`n"

                Write-Pass ("Update-Modus: Delta-Update (+{0} neu, ~{1} geändert, -{2} gelöscht, {3} unverändert übersprungen)" -f $addedArr.Count, $modifiedArr.Count, $deletedArr.Count, $unchangedCount)
                foreach ($p in $addedArr)    { Write-Host "         + $p" }
                foreach ($p in $modifiedArr) { Write-Host "         ~ $p" }
                foreach ($p in $deletedArr)  { Write-Host "         - $p" }
            }
        }
    }

    if ($deployMode -eq 'full') {
        switch ($deltaReason) {
            'forced_full' {
                Write-Step 'Update-Modus: Full-Swap (explizit via -Full angefordert)'
            }
            'no_baseline_files' {
                Write-WarnLine 'Update-Modus: Full-Swap (einmalige SHA-256-Baseline wird erstellt – ab dem nächsten Update läuft der schnelle Delta-Modus).'
            }
            'no_remote_manifest' {
                Write-WarnLine 'Update-Modus: Full-Swap (einmalige SHA-256-Baseline wird erstellt – ab dem nächsten Update läuft der schnelle Delta-Modus).'
            }
            'threshold_exceeded' {
                Write-WarnLine "Update-Modus: Full-Swap (> $($script:DeltaMaxFiles) geänderte Dateien – automatischer Wechsel auf atomaren Verzeichnis-Swap)."
            }
        }

        $uploadLines = @(
            "cd $RemoteDir",
            '-mkdir var/deploy-staging',
            '-mkdir var/deploy-backups',
            "mkdir $stageRel",
            "mkdir $stageRel/config",
            "mkdir $stageRel/public",
            "mkdir $stageRel/bin",
            "mkdir $stageRel/docs",
            "cd $stageRel",
            "put -r `"$pUnix/src`"",
            "put -r `"$pUnix/vendor`"",
            "put -r `"$pUnix/templates`"",
            "put -r `"$pUnix/resources`"",
            "put -r `"$pUnix/migrations`"",
            'cd config',
            "put -r `"$pUnix/config/htaccess`"",
            "put `"$pUnix/config/routes.php`" routes.php",
            "put `"$pUnix/config/bootstrap.example.php`" bootstrap.example.php",
            'cd ../public',
            "put -r `"$pUnix/public/assets`"",
            "put `"$pUnix/public/index.php`" index.php",
            'cd ../bin',
            "put `"$pUnix/bin/doctrine`" doctrine",
            'cd ../docs',
            "put `"$pUnix/docs/sbom.cdx.json`" sbom.cdx.json",
            'cd ..',
            "put `"$pUnix/composer.json`" composer.json",
            "put `"$pUnix/composer.lock`" composer.lock"
        ) -join "`n"

        $fullSwapList = New-Object System.Collections.Generic.List[string]
        foreach ($line in @(
            "cd $RemoteDir",
            "mkdir $prevRel",
            "mkdir $prevRel/config",
            "mkdir $prevRel/public",
            "mkdir $prevRel/bin",
            "mkdir $prevRel/docs",
            "-rename src $prevRel/src",
            "-rename vendor $prevRel/vendor",
            "-rename templates $prevRel/templates",
            "-rename resources $prevRel/resources",
            "-rename migrations $prevRel/migrations",
            "-rename config/htaccess $prevRel/config/htaccess",
            "-rename public/assets $prevRel/public/assets",
            "-rename public/index.php $prevRel/public/index.php",
            "-rename bin/doctrine $prevRel/bin/doctrine",
            "-rename composer.json $prevRel/composer.json",
            "-rename composer.lock $prevRel/composer.lock",
            "-rename config/routes.php $prevRel/config/routes.php",
            "-rename config/bootstrap.example.php $prevRel/config/bootstrap.example.php",
            "-rename docs/sbom.cdx.json $prevRel/docs/sbom.cdx.json",
            "-rename var/cache/twig $prevRel/cache-twig",
            "-rename var/cache/doctrine $prevRel/cache-doctrine",
            "rename $stageRel/src src",
            "rename $stageRel/vendor vendor",
            "rename $stageRel/templates templates",
            "rename $stageRel/resources resources",
            "rename $stageRel/migrations migrations",
            "rename $stageRel/config/htaccess config/htaccess",
            "rename $stageRel/public/assets public/assets",
            "rename $stageRel/public/index.php public/index.php",
            "rename $stageRel/bin/doctrine bin/doctrine",
            "rename $stageRel/composer.json composer.json",
            "rename $stageRel/composer.lock composer.lock",
            "rename $stageRel/config/routes.php config/routes.php",
            "rename $stageRel/config/bootstrap.example.php config/bootstrap.example.php",
            "rename $stageRel/docs/sbom.cdx.json docs/sbom.cdx.json",
            "-rmdir $stageRel/config",
            "-rmdir $stageRel/public",
            "-rmdir $stageRel/bin",
            "-rmdir $stageRel/docs",
            "-rmdir $stageRel",
            "put `"$newJsonUnix`" var/.deployed-release.json"
        )) {
            $fullSwapList.Add($line)
        }
        if (Test-Path -LiteralPath $remoteDeployedJson -PathType Leaf) {
            $remJsonUnix = $remoteDeployedJson -replace '\\', '/'
            $fullSwapList.Add("put `"$remJsonUnix`" $prevRel/previous-deployed-release.json")
        }
        $swapLines = $fullSwapList -join "`n"
    }

    Write-Utf8NoBom -Path $uploadBatch -Content ($uploadLines + "`n")
    Write-Utf8NoBom -Path $swapBatch -Content ($swapLines + "`n")

    if ($DryRun) {
        Write-WarnLine 'DRY-RUN aktiv – es werden KEINE Daten hochgeladen oder am Server verändert.'
        Write-Host ''
        Write-Host '=== DRY-RUN Zusammenfassung ==='
        Write-Host "  Ziel-Server     : ${User}@${HostName}:${Port}"
        Write-Host "  Remote-Ordner   : $RemoteDir"
        Write-Host "  Version         : $deployVersion (Commit: $deployGitSha)"
        Write-Host "  Update-Modus    : $deployMode"
        Write-Host "  Staging-Pfad    : $stageRel"
        Write-Host "  Rollback-Backup : $prevRel"
        Write-Host '  Geschützt       : config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*'
        Write-Host ''
        Write-Host '--- Geplanter Upload-Batch ---'
        Write-Host $uploadLines
        Write-Host ''
        Write-Host '--- Geplanter Swap-Batch ---'
        Write-Host $swapLines
        Write-Host ''
        Write-Host '--- Neues var/.deployed-release.json (Zusammenfassung) ---'
        Write-Host (Format-ManifestSummary -MetaObj $metaObj)
        exit 0
    }

    # 7. Upload & Swap ausführen
    Write-Step "Lade Update-Payload ($deployMode) unterbrechungsfrei nach $stageRel hoch..."
    $upCode = Invoke-SftpBatch -BatchFile $uploadBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
    if ($upCode -ne 0) {
        Fail-Deploy "SFTP-Upload fehlgeschlagen (Exit $upCode). Die laufende Produktionsinstanz wurde NICHT verändert!"
    }
    Write-Pass 'Upload ins Staging-Verzeichnis abgeschlossen.'

    Write-Step "Führe $deployMode-Swap & Cache-Invalidierung aus..."
    $swapCode = Invoke-SftpBatch -BatchFile $swapBatch -SftpHost $HostName -SftpUser $User -SftpPort $Port -KeyFile $IdentityFile
    if ($swapCode -ne 0) {
        Fail-Deploy "SFTP-Swap fehlgeschlagen (Exit $swapCode)! Nutze ggf. -Rollback $prevName."
    }
    Write-Pass "Produktions-Update auf '$deployVersion' ($deployMode) erfolgreich live geschaltet!"

    # 7b. Optionale automatische Datenbank-Migration nach dem Swap (E-006)
    if ($AllowMigrations) {
        if (-not [string]::IsNullOrWhiteSpace($PingHost)) {
            Invoke-RemoteDbTask -Action 'migrate' -ForceReset $false -WorkDir $tmpWorkDir
        }
        else {
            Write-WarnLine '-AllowMigrations aktiv, aber kein -PingHost angegeben – DB-Migrationen wurden noch nicht automatisch ausgeführt.'
            Write-WarnLine "Ausstehende Migrationen direkt ausführen mit: .\scripts\deploy-update.ps1 -DbMigrate -HostName $HostName -User $User -RemoteDir $RemoteDir -PingHost <ping-subdomain>"
        }
    }

    # 8. Optionaler Health-Check
    if (-not [string]::IsNullOrWhiteSpace($HealthUrl)) {
        Write-Step "Prüfe Live-Erreichbarkeit: $HealthUrl"
        $statusCode = 0
        try {
            $resp = Invoke-WebRequest -Uri $HealthUrl -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 0 -ErrorAction Stop
            $statusCode = [int]$resp.StatusCode
        }
        catch {
            $errResp = $_.Exception.Response
            if ($null -ne $errResp) {
                $statusCode = [int]$errResp.StatusCode
            }
            else {
                Write-WarnLine ("Health-Check fehlgeschlagen: " + $_.Exception.Message)
            }
        }

        if ($statusCode -in @(200, 302, 401)) {
            Write-Pass "Health-Check erfolgreich (HTTP $statusCode)."
        }
        elseif ($statusCode -gt 0) {
            Write-WarnLine "Health-Check meldete HTTP $statusCode! Bitte sofort prüfen."
        }
    }

    Write-Host ''
    Write-Host 'Update erfolgreich abgeschlossen!' -ForegroundColor Green
    Write-Host "  Live-Version    : $deployVersion"
    Write-Host "  Rollback-Backup : $RemoteDir/$prevRel"
    Write-Host '  Notfall-Rollback:'
    $idFlag = if (-not [string]::IsNullOrWhiteSpace($IdentityFile)) { " -IdentityFile `"$IdentityFile`"" } else { '' }
    Write-Host "    .\scripts\deploy-update.ps1 -HostName $HostName -User $User -Port $Port -RemoteDir $RemoteDir$idFlag -Rollback $prevName"
}
finally {
    if (Test-Path -LiteralPath $tmpWorkDir) {
        Remove-Item -LiteralPath $tmpWorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
