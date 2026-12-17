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

curl -fsS --proto '=https' --tlsv1.2 --http1.1 --connect-timeout 10 -m 20 --retry 3 --retry-delay 3 --retry-all-errors -X POST "\${HEARTBEAT_URL}" \
  -H "Authorization: Bearer \${HEARTBEAT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "\${PAYLOAD}" >/dev/null
BASH;

        $linuxMetricsScript = <<<BASH
#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077

# Konfiguration aus geschützter Env-Datei laden (chmod 600):
#   HEARTBEAT_URL="{$apiUrl}"
#   HEARTBEAT_TOKEN="<DEVICE_PING_TOKEN>"
#   EXTRA_MOUNTS="/var /home"
CONFIG_FILE="\${HEARTBEAT_CONFIG:-/etc/heartbeat-monitor.env}"
if [[ -r "\${CONFIG_FILE}" ]]; then
  source "\${CONFIG_FILE}"
fi

: "\${HEARTBEAT_URL:={$apiUrl}}"
: "\${HEARTBEAT_TOKEN:?HEARTBEAT_TOKEN muss gesetzt sein}"
EXTRA_MOUNTS="\${EXTRA_MOUNTS:-}"
CURL_TIMEOUT="\${CURL_TIMEOUT:-30}"
CURL_CONNECT_TIMEOUT="\${CURL_CONNECT_TIMEOUT:-15}"
CURL_MAX_ATTEMPTS="\${CURL_MAX_ATTEMPTS:-5}"
CURL_FORCE_IPV4="\${CURL_FORCE_IPV4:-0}"

now_ms() {
  local ms
  ms="\$(date +%s%3N 2>/dev/null || true)"
  if [[ "\${ms}" =~ ^[0-9]+\$ ]]; then printf '%s' "\${ms}"; else printf '%s000' "\$(date +%s)"; fi
}
json_escape() {
  printf '%s' "\$1" | tr '\r\n\t' '   ' | sed -e 's/\\\\/\\\\\\\\/g' -e 's/"/\\\\"/g'
}

START_MS="\$(now_ms)"
RUN_ID="cron-\$(date -u +%Y%m%d-%H%M%S)"
HOSTNAME_SHORT="\$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo 'linux')"

# CPU (1s-Delta aus /proc/stat) & Load
read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
sleep 1
read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
CPU_PCT="\$(awk -v u1="\$u1" -v n1="\$n1" -v s1="\$s1" -v i1="\$i1" -v w1="\$w1" -v q1="\$q1" -v sq1="\$sq1" -v st1="\$st1" \\
                -v u2="\$u2" -v n2="\$n2" -v s2="\$s2" -v i2="\$i2" -v w2="\$w2" -v q2="\$q2" -v sq2="\$sq2" -v st2="\$st2" \\
  'BEGIN { t1=u1+n1+s1+i1+w1+q1+sq1+st1; idle1=i1+w1; t2=u2+n2+s2+i2+w2+q2+sq2+st2; idle2=i2+w2; dt=t2-t1; di=idle2-idle1; printf "%.1f", (dt>0 ? ((dt-di)*100.0/dt) : 0.0); }')"
CPU_CORES="\$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)"
read -r LOAD_1M LOAD_5M LOAD_15M _ < /proc/loadavg
LOAD_1M_PER_CORE="\$(awk -v l="\${LOAD_1M}" -v c="\${CPU_CORES}" 'BEGIN { printf "%.2f", (c>0 ? l/c : 0) }')"

# RAM & Swap (/proc/meminfo)
read -r MEM_TOTAL_MB MEM_USED_MB MEM_AVAIL_MB MEM_PCT SWAP_USED_MB SWAP_PCT < <(
  awk '/^MemTotal:/{mt=\$2}/^MemAvailable:/{ma=\$2;h=1}/^MemFree:/{mf=\$2}/^Buffers:/{b=\$2}/^Cached:/{c=\$2}/^SwapTotal:/{st=\$2}/^SwapFree:/{sf=\$2}
       END{if(!h)ma=mf+b+c;mu=(mt>ma?mt-ma:0);mp=(mt>0?mu*100.0/mt:0);su=(st>sf?st-sf:0);sp=(st>0?su*100.0/st:0);printf "%.0f %.0f %.0f %.1f %.0f %.1f\\n",mt/1024,mu/1024,ma/1024,mp,su/1024,sp;}' /proc/meminfo
)

# Disk (/), Inodes, Uptime & Prozesse
read -r DISK_ROOT_PCT DISK_ROOT_FREE_GB < <(df -P -k / | awk 'NR==2 { gsub(/%/,"",\$5); printf "%.1f %.2f\\n", \$5+0, \$4/1048576.0 }')
INODE_ROOT_PCT="\$(df -P -i / | awk 'NR==2 { gsub(/%/,"",\$5); if (\$5 ~ /^[0-9]+(\\.[0-9]+)?\$/) print \$5 }')"
UPTIME_HOURS="\$(awk '{ printf "%.2f", \$1/3600.0 }' /proc/uptime)"
PROCS_TOTAL="\$(ps -e --no-headers 2>/dev/null | wc -l | tr -dc '0-9')"
ZOMBIE_PROCS="\$(ps -eo stat= 2>/dev/null | awk '\$1 ~ /^Z/ { c++ } END { print c+0 }')"
REBOOT_REQUIRED="false"; [[ -f /var/run/reboot-required ]] && REBOOT_REQUIRED="true"

METRICS_PARTS=()
add_num() { [[ -z "\$2" ]] && return 0; if [[ -n "\${3:-}" ]]; then METRICS_PARTS+=("\"\$1\":{\"value\":\$2,\"unit\":\"\$(json_escape "\$3")\"}"); else METRICS_PARTS+=("\"\$1\":\$2"); fi; }

add_num "cpu_percent" "\${CPU_PCT}" "%"; add_num "cpu_cores" "\${CPU_CORES}"
add_num "load_1m" "\${LOAD_1M}"; add_num "load_5m" "\${LOAD_5M}"; add_num "load_15m" "\${LOAD_15M}"; add_num "load_1m_per_core" "\${LOAD_1M_PER_CORE}"
add_num "mem_percent" "\${MEM_PCT}" "%"; add_num "mem_used_mb" "\${MEM_USED_MB}" "MB"; add_num "mem_available_mb" "\${MEM_AVAIL_MB}" "MB"; add_num "mem_total_mb" "\${MEM_TOTAL_MB}" "MB"
add_num "swap_percent" "\${SWAP_PCT}" "%"; add_num "swap_used_mb" "\${SWAP_USED_MB}" "MB"
add_num "disk_root_percent" "\${DISK_ROOT_PCT}" "%"; add_num "disk_root_free_gb" "\${DISK_ROOT_FREE_GB}" "GB"
[[ -n "\${INODE_ROOT_PCT}" ]] && add_num "inode_root_percent" "\${INODE_ROOT_PCT}" "%"
add_num "uptime_hours" "\${UPTIME_HOURS}" "h"; add_num "processes_total" "\${PROCS_TOTAL:-0}"; add_num "zombie_processes" "\${ZOMBIE_PROCS:-0}"
METRICS_PARTS+=("\"reboot_required\":\${REBOOT_REQUIRED}")

for mp in \${EXTRA_MOUNTS}; do
  [[ -d "\${mp}" ]] || continue
  slug="\$(printf '%s' "\${mp}" | sed -E 's#^/+##; s#[^a-zA-Z0-9._-]+#_#g; s#^_+|_+\$##g' | cut -c1-40)"
  [[ -z "\${slug}" ]] && continue
  read -r mp_pct mp_free_gb < <(df -P -k "\${mp}" | awk 'NR==2 { gsub(/%/,"",\$5); printf "%.1f %.2f\\n", \$5+0, \$4/1048576.0 }')
  add_num "disk_\${slug}_percent" "\${mp_pct}" "%"; add_num "disk_\${slug}_free_gb" "\${mp_free_gb}" "GB"
done

# Optionale Auto-Erkennung: CPU-Temp, systemd, APT, Docker, mdraid
if [[ -r /sys/class/thermal/thermal_zone0/temp ]]; then
  RAW_TEMP="\$(tr -dc '0-9-' < /sys/class/thermal/thermal_zone0/temp)"
  [[ "\${RAW_TEMP}" =~ ^-?[0-9]+\$ ]] && add_num "cpu_temp" "\$(awk -v t="\${RAW_TEMP}" 'BEGIN { printf "%.1f", t/1000.0 }')" "°C"
fi
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  add_num "systemd_failed_units" "\$(systemctl --failed --no-legend --no-pager 2>/dev/null | awk 'NF { c++ } END { print c+0 }')"
fi
if [[ -x /usr/lib/update-notifier/apt-check ]]; then
  IFS=';' read -r APT_TOTAL APT_SEC < <(/usr/lib/update-notifier/apt-check 2>&1 || true)
  [[ "\${APT_TOTAL:-}" =~ ^[0-9]+\$ ]] && add_num "apt_updates_pending" "\${APT_TOTAL}"
  [[ "\${APT_SEC:-}" =~ ^[0-9]+\$ ]] && add_num "apt_security_updates" "\${APT_SEC}"
fi
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  add_num "docker_containers_running" "\$(docker ps -q 2>/dev/null | wc -l | tr -dc '0-9')"
  add_num "docker_containers_unhealthy" "\$(docker ps -q --filter health=unhealthy 2>/dev/null | wc -l | tr -dc '0-9')"
fi
if [[ -r /proc/mdstat ]] && grep -q '^md[0-9]' /proc/mdstat; then
  add_num "mdraid_degraded" "\$(grep -cE '\\[[U_]*_[U_]*\\]' /proc/mdstat || true)"
fi

END_MS="\$(now_ms)"; DURATION_MS=\$(( END_MS >= START_MS ? END_MS - START_MS : 0 ))
MESSAGE="\$(json_escape "\${HOSTNAME_SHORT}: CPU \${CPU_PCT}%, RAM \${MEM_PCT}%, Disk / \${DISK_ROOT_PCT}%, Load \${LOAD_1M}")"
METRICS_JSON="\$(IFS=,; printf '%s' "\${METRICS_PARTS[*]}")"
PAYLOAD="{\"status\":\"up\",\"message\":\"\${MESSAGE}\",\"duration_ms\":\${DURATION_MS},\"exit_code\":0,\"run_id\":\"\${RUN_ID}\",\"metrics\":{\${METRICS_JSON}}}"

send_heartbeat() {
  local attempt=1 max_attempts="\${CURL_MAX_ATTEMPTS}" delay=5 rc=0 http_code="" err_msg="" retryable=0
  local -a curl_opts=()
  [[ "\${CURL_FORCE_IPV4}" == "1" ]] && curl_opts+=(-4)
  while (( attempt <= max_attempts )); do
    rc=0; http_code=""
    err_msg="\$(curl -fsS --proto '=https' --tlsv1.2 --http1.1 "\${curl_opts[@]+"\${curl_opts[@]}"}" --connect-timeout "\${CURL_CONNECT_TIMEOUT}" --max-time "\${CURL_TIMEOUT}" \\
      -o /dev/null -w '%{http_code}' -X POST "\${HEARTBEAT_URL}" \\
      -H "Content-Type: application/json" -H "Accept: application/json" -K - \\
      --data-binary "\${PAYLOAD}" 2>&1 <<EOF
header = "Authorization: Bearer \${HEARTBEAT_TOKEN}"
EOF
    )" || rc=\$?
    (( rc == 0 )) && return 0
    [[ "\${err_msg}" =~ ([0-9]{3})\$ ]] && http_code="\${BASH_REMATCH[1]}"
    retryable=0
    case "\${rc}" in
      6|7|28|35|52|56) retryable=1 ;;
      22) [[ "\${http_code}" == "429" || "\${http_code}" =~ ^5[0-9]{2}\$ ]] && retryable=1 ;;
    esac
    if (( retryable == 0 || attempt == max_attempts )); then
      printf '[heartbeat] fehlgeschlagen nach %d/%d Versuch(en) (rc=%d): %s\\n' "\${attempt}" "\${max_attempts}" "\${rc}" "\${err_msg}" >&2
      return "\${rc}"
    fi
    sleep "\${delay}"; delay=\$(( delay * 2 )); attempt=\$(( attempt + 1 ))
  done
}
send_heartbeat
BASH;

        $qnapMetricsScript = <<<BASH
# Einrichtung auf QNAP QTS (persistent über Reboots, vollständiges Skript: scripts/qnap-heartbeat-metrics.sh)
# 1. Verzeichnis anlegen & Skript kopieren:
mkdir -p /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor
cp qnap-heartbeat-metrics.sh /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/
chmod 700 /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/qnap-heartbeat-metrics.sh

# 2. Geschützte Env-Datei anlegen (chmod 600):
cat <<'EOF' > /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env
HEARTBEAT_URL="{$apiUrl}"
HEARTBEAT_TOKEN="<DEVICE_PING_TOKEN>"
# Optional: zusätzliche Mountpoints (leerzeichengetrennt)
# EXTRA_MOUNTS="/share/USB_BACKUP"
# Optional: Firmware- & App-Center-Update-Prüfung (Standard: 1 = aktiv, alle 6 h gecacht)
ENABLE_UPDATE_CHECK=1
UPDATE_CHECK_INTERVAL_HOURS=6
EOF
chmod 600 /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env

# 3. Persistenter QNAP-Cronjob (/etc/config/crontab – läuft als admin/root):
echo '*/5 * * * * /bin/bash /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/qnap-heartbeat-metrics.sh >/dev/null 2>&1' | sudo tee -a /etc/config/crontab >/dev/null
sudo crontab /etc/config/crontab && sudo /etc/init.d/crond.sh restart

# Erfasste QNAP-Metriken (via getsysinfo, getcfg, /proc/mdstat, QTS App-Center-XML):
#   cpu_percent, cpu_temp, sys_temp, sys_fan_min_rpm, hdd_count, hdd_temp_max,
#   hdd_smart_errors, disk_cachedev1_data_percent/_free_gb, mdraid_degraded,
#   docker_containers_running/_unhealthy, qnap_fw_update_available, qnap_qpkg_updates_pending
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

        $crontabJitterSnippet = <<<'CRON'
# /etc/cron.d/heartbeat-metrics – Lastverteilung bei mehreren Servern
SHELL=/bin/bash

# 1. Empfohlen: Deterministischer Host-Offset (0-44 s, konstanter Ping-Abstand pro Server,
#    identische Datei auf allen Servern ausrollbar; % muss in Crontabs als \% escaped werden)
*/5 * * * * root sleep $(( 0x$(hostname | md5sum | cut -c1-4) \% 45 )) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh

# 2. Alternative: Zufälliger Jitter pro Lauf (POSIX-sicher ohne bash/%-Escaping;
#    Grace-Period im Monitoring >= Intervall + max. Jitter wählen)
# */5 * * * * root sleep $(shuf -i 0-45 -n 1) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh

# 3. Bei Mehr-Minuten-Intervallen zusätzlich Startminuten staffeln:
#    Server A: 0-59/5 * * * *   |   Server B: 1-59/5 * * * *   |   Server C: 2-59/5 * * * *
#
# 4. Alternative mit systemd-Timer (setzt den festen Host-Offset nativ ohne sleep um):
#    [Timer]
#    OnCalendar=*:0/5
#    RandomizedDelaySec=45s
#    FixedRandomDelay=true
CRON;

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
                title: 'Bash-Skript (Minimal-Vorlage)',
                language: 'Bash',
                description: 'Sendet Laufzeit, Plattenbelegung und Systemlast geschützt im Authorization-Header via curl.',
                code: $bashScript,
            ),
            'bash_linux_metrics' => new HelpCodeSnippet(
                id: 'help-script-linux-metrics',
                title: 'Vollständiges Linux-Server-Cron-Skript (scripts/linux-heartbeat-metrics.sh)',
                language: 'Bash',
                description: 'Erfasst CPU, Load, RAM/Swap, Disk/Inodes, Uptime, Prozesse, Reboot-Status sowie optional CPU-Temperatur, systemd, APT, Docker und mdraid ohne jq/Python. Übergibt das Bearer-Token via stdin (curl -K -) statt in der Prozessliste.',
                code: $linuxMetricsScript,
            ),
            'bash_qnap_metrics' => new HelpCodeSnippet(
                id: 'help-script-qnap-metrics',
                title: 'QNAP QTS NAS-Cron-Skript (scripts/qnap-heartbeat-metrics.sh)',
                language: 'Bash',
                description: 'QNAP-spezifische, BusyBox-kompatible Variante mit persistentem /etc/config/crontab-Setup: erfasst Hardware-Sensoren (getsysinfo: CPU-/System-/HDD-Temperatur, Lüfter-RPM, SMART-Fehler), Daten-Volumes, RAID, Container Station sowie gecachte Firmware- & App-Center-Update-Prüfungen.',
                code: $qnapMetricsScript,
            ),
            'crontab_jitter' => new HelpCodeSnippet(
                id: 'help-script-crontab-jitter',
                title: 'Crontab-Einrichtung mit Jitter / Host-Offset (Lastverteilung)',
                language: 'Cron',
                description: 'Verhindert gleichzeitige Ping-Spitzen zur vollen Minute (wichtig bei Shared-Hosting-Prozesslimits). Der deterministische Host-Offset hält den Ping-Abstand je Server konstant.',
                code: $crontabJitterSnippet,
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
