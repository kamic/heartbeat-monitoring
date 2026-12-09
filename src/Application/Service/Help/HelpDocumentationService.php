<?php

declare(strict_types=1);

namespace App\Application\Service\Help;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\HeartbeatAdapterType;

/**
 * Erzeugt die strukturierte In-App-Dokumentation für `/help` und `/help/{section}` (T6.6).
 *
 * Sicherheits- & Compliance-Garantien (OWASP ASVS 5.0.0):
 * - V1.2.1: Alle dynamischen URLs und Code-Beispiele werden als Rohdaten an Twig übergeben und
 *   kontextgerecht im Template auto-escaped (0 unescaped `|raw`-Ausgaben, 0 hartkodierte URLs in Templates).
 * - V13.4.5: Zugriff ausschließlich für authentifizierte Benutzer hinter `RequireAuthMiddleware`;
 *   es werden niemals echte Tokens, Passwörter, Cron-Secrets oder Geräte-Schlüssel eingebettet.
 *   Interne Systemkonfiguration (Endpunkt-Aktivierungsstatus, konfigurierte IMAP-Postfachadresse,
 *   individuelle Admin-Limits) wird ausschließlich Administratoren angezeigt.
 */
final readonly class HelpDocumentationService
{
    public const string SECTION_CRON = 'cron-job';
    public const string SECTION_MIGRATION = 'migration';
    public const string SECTION_CUSTOM_API = 'custom-api';
    public const string SECTION_EMAIL = 'email-heartbeats';
    public const string SECTION_SECURITY = 'security-mfa';

    private const int DEFAULT_MAX_BODY_BYTES = 10240;
    private const int DEFAULT_PING_RATE_LIMIT = 30;
    private const int DEFAULT_IMAP_POLL_MINUTES = 2;
    private const int DEFAULT_SESSION_IDLE_MINUTES = 30;
    private const int DEFAULT_SESSION_ABSOLUTE_HOURS = 12;
    private const int DEFAULT_SESSION_MAX_CONCURRENT = 5;
    private const int REAUTH_WINDOW_MINUTES = 10;

    public function __construct(
        private BootstrapConfig $config,
        private SettingsService $settingsService,
        private HeartbeatAdapterRegistry $adapterRegistry,
    ) {
    }

    /**
     * Liefert die feste, allowlistete Liste aller 5 Hilfethemen in Lesereihenfolge.
     *
     * @return list<HelpTopicSummary>
     */
    public function getTopics(): array
    {
        return [
            new HelpTopicSummary(
                slug: self::SECTION_CRON,
                title: '1. Einrichtung von cron-job.org',
                shortTitle: 'cron-job.org',
                summary: 'Externen Cron-Trigger auf POST /cron/run mit Bearer-Auth, DB-Mutex, <15s-Zeitbudget und Watchdog einrichten.',
                icon: 'clock',
            ),
            new HelpTopicSummary(
                slug: self::SECTION_MIGRATION,
                title: '2. Migration von healthchecks.io & Uptime Kuma',
                shortTitle: 'Migration (HC & Uptime Kuma)',
                summary: 'Drop-in-kompatible Ping-URLs, Slug-Schlüssel, Exit-Codes, ?rid=-Laufzeit, Uptime-Kuma-Push, Webhooks & Parallelbetrieb.',
                icon: 'refresh-cw',
            ),
            new HelpTopicSummary(
                slug: self::SECTION_CUSTOM_API,
                title: '3. Eigener JSON-Metrik-Endpunkt & Beispiel-Skripte',
                shortTitle: 'Custom JSON API & Skripte',
                summary: 'Vollständige Schema-Referenz für POST /api/v1/heartbeat inkl. Metriken, Schwellwerten sowie Bash-, PowerShell-, Python- & Home-Assistant-Skripten.',
                icon: 'cpu',
            ),
            new HelpTopicSummary(
                slug: self::SECTION_EMAIL,
                title: '4. E-Mail-Heartbeats via TLS-IMAP',
                shortTitle: 'E-Mail-Heartbeats (IMAP)',
                summary: 'Pure-PHP-TLS-IMAP ohne ext-imap: Plus-Adressierung, Betreff-Tokens, Absender-Allowlist und Subject-/Body-Keyword-Filter.',
                icon: 'mail',
            ),
            new HelpTopicSummary(
                slug: self::SECTION_SECURITY,
                title: '5. Passkeys / 2FA & Notfall-Recovery',
                shortTitle: 'Passkeys, 2FA & Recovery',
                summary: 'Zwingende MFA (Passkeys/WebAuthn & TOTP), Einmal-Recovery-Codes, Sitzungsverwaltung, Re-Auth und Vorgehen bei Geräteverlust.',
                icon: 'shield',
            ),
        ];
    }

    public function getOverview(User $actor): HelpOverviewData
    {
        $isAdmin = $actor->isAdmin();

        return new HelpOverviewData(
            appName: $this->resolveAppName(),
            pingBaseUrl: $this->resolvePingBaseUrl(),
            uiBaseUrl: $this->resolveUiBaseUrl(),
            singleHostMode: $this->config->singleHostMode,
            isAdmin: $isAdmin,
            topics: $this->getTopics(),
            endpointStatuses: $isAdmin ? $this->buildEndpointStatuses() : [],
        );
    }

    public function getSection(User $actor, string $slug): ?HelpSectionData
    {
        $normalized = strtolower(trim($slug));
        $topics = $this->getTopics();
        $foundIndex = null;

        foreach ($topics as $index => $topic) {
            if ($topic->slug === $normalized) {
                $foundIndex = $index;
                break;
            }
        }

        if ($foundIndex === null) {
            return null;
        }

        $isAdmin = $actor->isAdmin();
        $pingBaseUrl = $this->resolvePingBaseUrl();
        $uiBaseUrl = $this->resolveUiBaseUrl();
        $limits = $this->buildLimits($isAdmin);

        $previousTopic = $foundIndex > 0 ? $topics[$foundIndex - 1] : null;
        $nextTopic = $foundIndex + 1 < count($topics) ? $topics[$foundIndex + 1] : null;

        return new HelpSectionData(
            appName: $this->resolveAppName(),
            topic: $topics[$foundIndex],
            topics: $topics,
            previousTopic: $previousTopic,
            nextTopic: $nextTopic,
            pingBaseUrl: $pingBaseUrl,
            uiBaseUrl: $uiBaseUrl,
            singleHostMode: $this->config->singleHostMode,
            isAdmin: $isAdmin,
            endpointStatuses: $isAdmin ? $this->buildEndpointStatuses() : [],
            urls: $this->buildSectionUrls($normalized, $pingBaseUrl, $uiBaseUrl, $isAdmin),
            snippets: $this->buildSectionSnippets($normalized, $pingBaseUrl, $isAdmin),
            limits: $limits,
        );
    }

    /**
     * @return list<HelpEndpointStatus>
     */
    private function buildEndpointStatuses(): array
    {
        $items = [
            [HeartbeatAdapterType::Healthchecks, 'Healthchecks.io'],
            [HeartbeatAdapterType::UptimeKuma, 'Uptime Kuma Push'],
            [HeartbeatAdapterType::CustomApi, 'Custom JSON Metric API'],
            [HeartbeatAdapterType::Webhook, 'Generischer Webhook'],
            [HeartbeatAdapterType::Email, 'E-Mail-Heartbeat (IMAP)'],
        ];

        $result = [];
        foreach ($items as [$type, $label]) {
            $result[] = new HelpEndpointStatus(
                key: $type->value,
                label: $label,
                enabled: $this->adapterRegistry->isSettingEnabled($type),
            );
        }

        return $result;
    }

    /**
     * @return array<string, int|string>
     */
    private function buildLimits(bool $isAdmin): array
    {
        $maxBodyBytes = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_SECURITY_MAX_PING_BODY_BYTES, self::DEFAULT_MAX_BODY_BYTES)
            : self::DEFAULT_MAX_BODY_BYTES;
        $pingRateLimit = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, self::DEFAULT_PING_RATE_LIMIT)
            : self::DEFAULT_PING_RATE_LIMIT;
        $imapPollMinutes = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_IMAP_POLL_INTERVAL_MINUTES, self::DEFAULT_IMAP_POLL_MINUTES)
            : self::DEFAULT_IMAP_POLL_MINUTES;
        $sessionIdleMinutes = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES, self::DEFAULT_SESSION_IDLE_MINUTES)
            : self::DEFAULT_SESSION_IDLE_MINUTES;
        $sessionAbsoluteHours = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_SESSION_ABSOLUTE_TIMEOUT_HOURS, self::DEFAULT_SESSION_ABSOLUTE_HOURS)
            : self::DEFAULT_SESSION_ABSOLUTE_HOURS;
        $sessionMaxConcurrent = $isAdmin
            ? $this->settingsService->getInt(SettingsService::KEY_SESSION_MAX_CONCURRENT, self::DEFAULT_SESSION_MAX_CONCURRENT)
            : self::DEFAULT_SESSION_MAX_CONCURRENT;

        return [
            'max_body_bytes' => $maxBodyBytes,
            'max_metrics_per_ping' => MetricRuleService::MAX_METRICS_PER_PING,
            'max_rules_per_device' => MetricRuleService::MAX_RULES_PER_DEVICE,
            'ping_rate_limit' => $pingRateLimit,
            'imap_timeout_seconds' => ImapPollingService::DEFAULT_TIMEOUT_SECONDS,
            'imap_batch_limit' => ImapPollingService::MAX_BATCH_SIZE,
            'imap_poll_minutes' => $imapPollMinutes,
            'session_idle_minutes' => $sessionIdleMinutes,
            'session_absolute_hours' => $sessionAbsoluteHours,
            'session_max_concurrent' => $sessionMaxConcurrent,
            'reauth_window_minutes' => self::REAUTH_WINDOW_MINUTES,
        ];
    }

    /**
     * @return array<string, string>
     */
    private function buildSectionUrls(string $section, string $pingBaseUrl, string $uiBaseUrl, bool $isAdmin): array
    {
        return match ($section) {
            self::SECTION_CRON => [
                'cron_endpoint' => $pingBaseUrl . '/cron/run',
                'ui_base' => $uiBaseUrl,
            ],
            self::SECTION_MIGRATION => [
                'hc_uuid' => $pingBaseUrl . '/ping/<DEVICE_UUID>',
                'hc_uuid_start' => $pingBaseUrl . '/ping/<DEVICE_UUID>/start',
                'hc_uuid_fail' => $pingBaseUrl . '/ping/<DEVICE_UUID>/fail',
                'hc_uuid_log' => $pingBaseUrl . '/ping/<DEVICE_UUID>/log',
                'hc_uuid_exit' => $pingBaseUrl . '/ping/<DEVICE_UUID>/<EXIT_CODE>',
                'hc_slug' => $pingBaseUrl . '/ping/<LOCATION_PING_KEY>/<DEVICE_SLUG>',
                'hc_bearer' => $pingBaseUrl . '/ping',
                'uptime_kuma_push' => $pingBaseUrl . '/api/push/<DEVICE_PING_TOKEN>?status=up&msg=OK&ping=42',
                'uptime_kuma_bearer' => $pingBaseUrl . '/api/push?status=up&msg=OK&ping=42',
                'webhook_url' => $pingBaseUrl . '/webhook/<DEVICE_PING_TOKEN>',
                'webhook_bearer' => $pingBaseUrl . '/webhook',
            ],
            self::SECTION_CUSTOM_API => [
                'api_bearer' => $pingBaseUrl . '/api/v1/heartbeat',
                'api_path_token' => $pingBaseUrl . '/api/v1/heartbeat/<DEVICE_PING_TOKEN>',
            ],
            self::SECTION_EMAIL => [
                'plus_address' => $this->buildEmailExampleAddress($isAdmin, '<DEVICE_PING_TOKEN>'),
                'plus_uuid_address' => $this->buildEmailExampleAddress($isAdmin, '<DEVICE_UUID>'),
                'subject_token' => '[hb:<DEVICE_PING_TOKEN>]',
                'subject_example' => 'Nächtliches NAS-Backup [hb:<DEVICE_PING_TOKEN>]',
            ],
            self::SECTION_SECURITY => [
                'ui_login' => $uiBaseUrl . '/login',
                'ui_account' => $uiBaseUrl . '/account',
            ],
            default => [],
        };
    }

    /**
     * @return array<string, HelpCodeSnippet>
     */
    private function buildSectionSnippets(string $section, string $pingBaseUrl, bool $isAdmin): array
    {
        return match ($section) {
            self::SECTION_CRON => $this->buildCronSnippets($pingBaseUrl),
            self::SECTION_MIGRATION => $this->buildMigrationSnippets($pingBaseUrl),
            self::SECTION_CUSTOM_API => $this->buildCustomApiSnippets($pingBaseUrl),
            self::SECTION_EMAIL => $this->buildEmailSnippets($isAdmin),
            default => [],
        };
    }

    /**
     * @return array<string, HelpCodeSnippet>
     */
    private function buildCronSnippets(string $pingBaseUrl): array
    {
        $cronUrl = $pingBaseUrl . '/cron/run';

        return [
            'cron_curl' => new HelpCodeSnippet(
                id: 'help-cron-curl',
                title: 'Manueller Testaufruf per curl',
                language: 'Bash / curl',
                description: 'Prüft die Erreichbarkeit und Authentifizierung des Cron-Endpunkts direkt von der Konsole.',
                code: sprintf(
                    "curl -fsS -m 20 -X POST \"%s\" \\\n  -H \"Authorization: Bearer <CRON_BEARER_TOKEN>\" \\\n  -H \"Accept: application/json\"",
                    $cronUrl,
                ),
            ),
            'cron_response' => new HelpCodeSnippet(
                id: 'help-cron-response',
                title: 'Beispielantwort (HTTP 200 OK, garantiert < 1 KB)',
                language: 'JSON',
                description: 'Kompakte Status-Rückmeldung für das Ausführungsprotokoll bei cron-job.org.',
                code: "{\n  \"ok\": true,\n  \"status\": \"ok\",\n  \"duration_ms\": 184,\n  \"imap\": \"skipped\",\n  \"evaluated\": 14,\n  \"down\": 0,\n  \"reminders\": 0,\n  \"watchdog\": \"sent\",\n  \"digest\": \"skipped\",\n  \"pruned\": \"skipped\",\n  \"updates\": \"skipped\"\n}",
            ),
        ];
    }

    /**
     * @return array<string, HelpCodeSnippet>
     */
    private function buildMigrationSnippets(string $pingBaseUrl): array
    {
        $hcUuid = $pingBaseUrl . '/ping/<DEVICE_UUID>';
        $hcSlug = $pingBaseUrl . '/ping/<LOCATION_PING_KEY>/<DEVICE_SLUG>';
        $kumaUrl = $pingBaseUrl . '/api/push/<DEVICE_PING_TOKEN>?status=up&msg=OK&ping=42';
        $webhookUrl = $pingBaseUrl . '/webhook/<DEVICE_PING_TOKEN>';

        $hcWrapper = <<<BASH
#!/usr/bin/env bash
set -u

PING_URL="{$hcUuid}"
RID="\$(cat /proc/sys/kernel/random/uuid 2>/dev/null || date +%s)"

# 1. Start-Signal senden (optional)
curl -fsS -m 10 --retry 3 "\${PING_URL}/start?rid=\${RID}" >/dev/null || true

# 2. Eigentlichen Job ausführen
/usr/local/bin/mein-backup-job.sh
EXIT_CODE=\$?

# 3. Exit-Code melden (0 = UP, 1..255 = FAIL; Laufzeit wird über ?rid= berechnet)
curl -fsS -m 10 --retry 3 -X POST "\${PING_URL}/\${EXIT_CODE}?rid=\${RID}" \
  --data-raw "Backup beendet mit Exit-Code \${EXIT_CODE}" >/dev/null
BASH;

        return [
            'hc_basic' => new HelpCodeSnippet(
                id: 'help-hc-basic',
                title: 'Healthchecks.io – Einfacher Ping (UUID oder Standort-Slug)',
                language: 'Bash / curl',
                description: 'Bestehende Skripte benötigen lediglich den Austausch der Basis-Domain.',
                code: sprintf(
                    "# Per Geräte-UUID (Drop-in-kompatibel)\ncurl -fsS -m 10 --retry 5 \"%s\"\n\n# Alternativ per Standort-Ping-Key und Auto-Slug\ncurl -fsS -m 10 --retry 5 \"%s\"",
                    $hcUuid,
                    $hcSlug,
                ),
            ),
            'hc_wrapper' => new HelpCodeSnippet(
                id: 'help-hc-wrapper',
                title: 'Healthchecks.io – Start, Laufzeitmessung (?rid=) & Exit-Code',
                language: 'Bash',
                description: 'Misst automatisch die exakte Laufzeit zwischen /start und /{exit_code} in Millisekunden.',
                code: $hcWrapper,
            ),
            'uptime_kuma' => new HelpCodeSnippet(
                id: 'help-uptime-kuma',
                title: 'Uptime Kuma Push – Kompatibler Aufruf',
                language: 'Bash / curl',
                description: 'Liefert exakt {"ok":true} und speichert ping automatisch als numerische Metrik ping_ms.',
                code: sprintf(
                    "# Erfolg inkl. Latenz (ping_ms)\ncurl -fsS -m 10 \"%s\"\n\n# Alternativ geschützt per Authorization-Bearer-Header\ncurl -fsS -m 10 -H \"Authorization: Bearer <DEVICE_PING_TOKEN>\" \\\n  \"%s/api/push?status=up&msg=OK&ping=42\"",
                    $kumaUrl,
                    $pingBaseUrl,
                ),
            ),
            'webhook' => new HelpCodeSnippet(
                id: 'help-webhook',
                title: 'Generischer Webhook (z. B. Synology, TrueNAS, Proxmox)',
                language: 'Bash / curl',
                description: 'Akzeptiert JSON, Form-URL-Encoded oder Plaintext und wertet optionale Keyword-Filter aus.',
                code: sprintf(
                    "curl -fsS -m 10 -X POST \"%s\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{\"status\":\"ok\",\"subject\":\"Proxmox Backup\",\"message\":\"VM 101 erfolgreich gesichert\"}'",
                    $webhookUrl,
                ),
            ),
        ];
    }

    /**
     * @return array<string, HelpCodeSnippet>
     */
    private function buildCustomApiSnippets(string $pingBaseUrl): array
    {
        $apiUrl = $pingBaseUrl . '/api/v1/heartbeat';

        $requestJson = <<<'JSON'
{
  "status": "up",
  "message": "Nächtliches Backup erfolgreich abgeschlossen",
  "duration_ms": 4210,
  "exit_code": 0,
  "run_id": "backup-2026-12-09-0300",
  "metrics": {
    "disk_percent": { "value": 74.2, "unit": "%" },
    "cpu_temp": { "value": 46.5, "unit": "°C" },
    "backup_size_gb": { "value": 128.4, "unit": "GB" },
    "raid_status": "ONLINE",
    "backup_ok": true
  }
}
JSON;

        $responseJson = <<<'JSON'
{
  "ok": true,
  "status": "up",
  "signal": "success",
  "metrics_stored": 5,
  "triggered_rules": 0
}
JSON;

        $bashScript = <<<BASH
#!/usr/bin/env bash
set -euo pipefail

HEARTBEAT_URL="{$apiUrl}"
HEARTBEAT_TOKEN="<DEVICE_PING_TOKEN>"

START_MS=\$(date +%s%3N)

# Beispiel-Metriken lokal ermitteln (Root-Partition in %)
DISK_PCT=\$(df --output=pcent / | tail -n 1 | tr -dc '0-9')
LOAD_1M=\$(awk '{print \$1}' /proc/loadavg)

# Optionalen Job ausführen
EXIT_CODE=0
STATUS="up"
MESSAGE="System-Check erfolgreich"

END_MS=\$(date +%s%3N)
DURATION_MS=\$((END_MS - START_MS))

PAYLOAD=\$(cat <<EOF
{
  "status": "\${STATUS}",
  "message": "\${MESSAGE}",
  "duration_ms": \${DURATION_MS},
  "exit_code": \${EXIT_CODE},
  "metrics": {
    "disk_percent": { "value": \${DISK_PCT}, "unit": "%" },
    "load_1m": { "value": \${LOAD_1M}, "unit": "" }
  }
}
EOF
)

curl -fsS -m 10 --retry 3 -X POST "\${HEARTBEAT_URL}" \
  -H "Authorization: Bearer \${HEARTBEAT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "\${PAYLOAD}" >/dev/null
BASH;

        $powershellScript = <<<POWERSHELL
#Requires -Version 5.1
\$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

\$HeartbeatUrl   = '{$apiUrl}'
\$HeartbeatToken = '<DEVICE_PING_TOKEN>'

\$sw = [System.Diagnostics.Stopwatch]::StartNew()

# Beispiel-Metrik: Belegung von Laufwerk C: in Prozent
\$drive   = Get-PSDrive -Name C
\$total   = \$drive.Used + \$drive.Free
\$diskPct = if (\$total -gt 0) { [math]::Round((\$drive.Used / \$total) * 100, 1) } else { 0 }

\$sw.Stop()

\$body = @{
    status      = 'up'
    message     = 'Windows-Server-Heartbeat erfolgreich'
    duration_ms = [int]\$sw.ElapsedMilliseconds
    exit_code   = 0
    metrics     = @{
        disk_c_percent = @{ value = \$diskPct; unit = '%' }
        free_gb        = @{ value = [math]::Round(\$drive.Free / 1GB, 2); unit = 'GB' }
        backup_ok      = \$true
    }
} | ConvertTo-Json -Depth 5 -Compress

\$headers = @{
    'Authorization' = "Bearer \$HeartbeatToken"
    'Accept'        = 'application/json'
}

\$response = Invoke-RestMethod `
    -Uri \$HeartbeatUrl `
    -Method Post `
    -Headers \$headers `
    -ContentType 'application/json; charset=utf-8' `
    -Body \$body `
    -TimeoutSec 10

Write-Output "Heartbeat gesendet: status=\$(\$response.status), metrics=\$(\$response.metrics_stored)"
POWERSHELL;

        $pythonScript = <<<PYTHON
#!/usr/bin/env python3
"""Heartbeat-Client ohne externe Abhängigkeiten (Python 3 Standardbibliothek)."""

import json
import shutil
import time
import urllib.error
import urllib.request

HEARTBEAT_URL = "{$apiUrl}"
HEARTBEAT_TOKEN = "<DEVICE_PING_TOKEN>"


def send_heartbeat() -> None:
    started = time.monotonic()

    # Beispiel-Metrik: Festplattenbelegung von "/"
    usage = shutil.disk_usage("/")
    disk_percent = round((usage.used / usage.total) * 100.0, 1)
    free_gb = round(usage.free / (1024 ** 3), 2)

    duration_ms = int((time.monotonic() - started) * 1000)

    payload = {
        "status": "up",
        "message": "Python-Heartbeat erfolgreich",
        "duration_ms": duration_ms,
        "exit_code": 0,
        "metrics": {
            "disk_percent": {"value": disk_percent, "unit": "%"},
            "free_gb": {"value": free_gb, "unit": "GB"},
            "service_ok": True,
        },
    }

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        HEARTBEAT_URL,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {HEARTBEAT_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))
            print(f"OK: status={result.get('status')} metrics={result.get('metrics_stored')}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP-Fehler {exc.code}: {body}") from exc


if __name__ == "__main__":
    send_heartbeat()
PYTHON;

        $homeAssistantYaml = <<<YAML
# 1. In secrets.yaml speichern (niemals ins Git-Repository committen):
# heartbeat_ha_bearer: "Bearer <DEVICE_PING_TOKEN>"

# 2. In configuration.yaml einfügen:
rest_command:
  heartbeat_push:
    url: "{$apiUrl}"
    method: post
    timeout: 10
    headers:
      Authorization: !secret heartbeat_ha_bearer
      Content-Type: "application/json"
      Accept: "application/json"
    payload: >-
      {
        "status": "{{ status | default('up') }}",
        "message": "{{ message | default('Home Assistant online') }}",
        "metrics": {
          "cpu_temp": {
            "value": {{ states('sensor.processor_temperature') | float(0) }},
            "unit": "°C"
          },
          "disk_percent": {
            "value": {{ states('sensor.disk_use_percent') | float(0) }},
            "unit": "%"
          },
          "ha_version": "{{ states('sensor.current_version') | default('unknown') }}"
        }
      }

# 3. Beispiel-Automation in automations.yaml (alle 5 Minuten):
alias: "Heartbeat Monitoring – Status senden"
description: "Sendet alle 5 Minuten Status und Systemmetriken an das Heartbeat-Dashboard."
triggers:
  - trigger: time_pattern
    minutes: "/5"
actions:
  - action: rest_command.heartbeat_push
    data:
      status: "up"
      message: "Home Assistant läuft regulär"
mode: single
YAML;

        return [
            'request_json' => new HelpCodeSnippet(
                id: 'help-api-request-json',
                title: 'Beispiel-Request (JSON)',
                language: 'JSON',
                description: 'Vollständiges Beispiel mit Status, Meldung, Laufzeit, Exit-Code, Run-ID und gemischten Metriken.',
                code: $requestJson,
            ),
            'response_json' => new HelpCodeSnippet(
                id: 'help-api-response-json',
                title: 'Beispiel-Antwort (HTTP 200 OK)',
                language: 'JSON',
                description: 'Bestätigt den resultierenden Gerätestatus, das effektive Signal und die ausgewerteten Schwellwertregeln.',
                code: $responseJson,
            ),
            'bash' => new HelpCodeSnippet(
                id: 'help-script-bash',
                title: 'Bash-Skript (Linux, NAS, Raspberry Pi, Proxmox)',
                language: 'Bash',
                description: 'Sendet Laufzeit, Plattenbelegung und Systemlast geschützt im Authorization-Header via curl.',
                code: $bashScript,
            ),
            'powershell' => new HelpCodeSnippet(
                id: 'help-script-powershell',
                title: 'PowerShell-Skript (Windows Server / Aufgabenplanung)',
                language: 'PowerShell',
                description: 'Nutzt Invoke-RestMethod mit erzwungenem TLS 1.2+ und Bearer-Token-Header.',
                code: $powershellScript,
            ),
            'python' => new HelpCodeSnippet(
                id: 'help-script-python',
                title: 'Python 3 (Standardbibliothek, keine externen Pakete)',
                language: 'Python',
                description: 'Sofort lauffähig ohne pip-Installationen via urllib.request und shutil.disk_usage.',
                code: $pythonScript,
            ),
            'home_assistant' => new HelpCodeSnippet(
                id: 'help-script-ha',
                title: 'Home Assistant (rest_command + Automation)',
                language: 'YAML',
                description: 'Speichert das Bearer-Token sicher in secrets.yaml und überträgt Sensordaten periodisch per Automation.',
                code: $homeAssistantYaml,
            ),
        ];
    }

    /**
     * @return array<string, HelpCodeSnippet>
     */
    private function buildEmailSnippets(bool $isAdmin): array
    {
        $plusAddress = $this->buildEmailExampleAddress($isAdmin, '<DEVICE_PING_TOKEN>');

        $mailExample = <<<TEXT
An: {$plusAddress}
Von: backup@nas.example.local
Betreff: Hyper Backup Bericht [hb:<DEVICE_PING_TOKEN>]

Aufgabe: Nächtliche Sicherung NAS -> Offsite
Status: Erfolgreich abgeschlossen
Dauer: 14 Minuten
TEXT;

        $filterExample = <<<TEXT
Erlaubte E-Mail-Absender (Allowlist):
backup@nas.example.local
@proxmox.example.local

Betreff-Keywords -> Ausfall (Fail):
FAILED
Fehler
Error

Betreff-Keywords -> Erfolg (Success):
Erfolgreich
COMPLETED
OK
TEXT;

        return [
            'mail_example' => new HelpCodeSnippet(
                id: 'help-email-example',
                title: 'Beispiel einer eingehenden Status-E-Mail',
                language: 'E-Mail',
                description: 'Sowohl die Plus-Adresse im Empfänger als auch das Token im Betreff ordnen die Mail eindeutig dem Gerät zu.',
                code: $mailExample,
            ),
            'filter_example' => new HelpCodeSnippet(
                id: 'help-email-filter',
                title: 'Empfohlene Filter-Regeln am Gerät (Absender + Keywords)',
                language: 'Filter-Konfiguration',
                description: 'Trifft ein Fail-Keyword zu, hat es immer Vorrang vor Success und Start (Groß-/Kleinschreibung aktiv).',
                code: $filterExample,
            ),
        ];
    }

    private function buildEmailExampleAddress(bool $isAdmin, string $tokenPlaceholder): string
    {
        if ($isAdmin) {
            $configuredUser = trim($this->settingsService->get(SettingsService::KEY_IMAP_USERNAME) ?? '');
            if ($configuredUser !== '' && str_contains($configuredUser, '@')) {
                [$local, $domain] = explode('@', $configuredUser, 2);
                $local = trim($local);
                $domain = trim($domain);
                if ($local !== '' && $domain !== '') {
                    return sprintf('%s+hb+%s@%s', $local, $tokenPlaceholder, $domain);
                }
            }
        }

        $host = $this->config->singleHostMode ? $this->config->uiHost : $this->config->pingHost;

        return sprintf('hb+%s@%s', $tokenPlaceholder, $host);
    }

    private function resolvePingBaseUrl(): string
    {
        $scheme = $this->config->requireHttps ? 'https' : 'http';
        $host = $this->config->singleHostMode ? $this->config->uiHost : $this->config->pingHost;

        return sprintf('%s://%s', $scheme, $host);
    }

    private function resolveUiBaseUrl(): string
    {
        $scheme = $this->config->requireHttps ? 'https' : 'http';

        return sprintf('%s://%s', $scheme, $this->config->uiHost);
    }

    private function resolveAppName(): string
    {
        $configured = trim($this->settingsService->get(SettingsService::KEY_APP_NAME) ?? '');

        return $configured !== '' ? $configured : 'Heartbeat Monitoring';
    }
}
