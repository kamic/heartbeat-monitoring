#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – Linux-Server Metrik-Agent (Custom JSON API)
# ==============================================================================
# Erfasst alle relevanten Systemmetriken eines Linux-Servers und sendet sie
# per HTTPS POST an `POST /api/v1/heartbeat` (Authorization: Bearer <token>).
#
# Abhängigkeiten: Nur Standard-Linux-Tools (bash, awk, df, ps, curl) – kein jq/Python.
#
# Einrichtung:
#   1. sudo install -m 0755 linux-heartbeat-metrics.sh /usr/local/bin/heartbeat-metrics.sh
#   2. sudo tee /etc/heartbeat-monitor.env >/dev/null <<'EOF'
#      HEARTBEAT_URL="https://hb.example.at/api/v1/heartbeat"
#      HEARTBEAT_TOKEN="<DEVICE_PING_TOKEN>"
#      EXTRA_MOUNTS="/var /home"
#      EOF
#      sudo chmod 600 /etc/heartbeat-monitor.env
#   3. Cron-Job (/etc/cron.d/heartbeat-metrics) – empfohlen mit Jitter / Host-Offset:
#      SHELL=/bin/bash
#      # Deterministischer Host-Offset (0-44 s, konstanter Abstand pro Server, identisch ausrollbar):
#      */5 * * * * root sleep $(( 0x$(hostname | md5sum | cut -c1-4) \% 45 )) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh
#      # Alternative (zufälliger Jitter ohne bash/%-Escaping):
#      # */5 * * * * root sleep $(shuf -i 0-45 -n 1) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh
#      # Tipp bei vielen Servern: zusätzlich Startminuten staffeln (0-59/5, 1-59/5, 2-59/5, ...).
# ==============================================================================

set -euo pipefail
export LC_ALL=C
umask 077

# Konfiguration aus geschützter Env-Datei laden (chmod 600)
CONFIG_FILE="${HEARTBEAT_CONFIG:-/etc/heartbeat-monitor.env}"
if [[ -r "${CONFIG_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${CONFIG_FILE}"
fi

: "${HEARTBEAT_URL:?HEARTBEAT_URL muss gesetzt sein (z. B. https://hb.example.at/api/v1/heartbeat)}"
: "${HEARTBEAT_TOKEN:?HEARTBEAT_TOKEN muss gesetzt sein}"

# Optional: zusätzliche Mountpoints (leerzeichengetrennt), z. B. "/var /home /mnt/backup"
EXTRA_MOUNTS="${EXTRA_MOUNTS:-}"
CURL_TIMEOUT="${CURL_TIMEOUT:-30}"
CURL_CONNECT_TIMEOUT="${CURL_CONNECT_TIMEOUT:-15}"
CURL_MAX_ATTEMPTS="${CURL_MAX_ATTEMPTS:-5}"
CURL_FORCE_IPV4="${CURL_FORCE_IPV4:-0}"

now_ms() {
  local ms
  ms="$(date +%s%3N 2>/dev/null || true)"
  if [[ "${ms}" =~ ^[0-9]+$ ]]; then
    printf '%s' "${ms}"
  else
    printf '%s000' "$(date +%s)"
  fi
}

json_escape() {
  printf '%s' "$1" | tr '\r\n\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

START_MS="$(now_ms)"
RUN_ID="cron-$(date -u +%Y%m%d-%H%M%S)"
HOSTNAME_SHORT="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo 'linux')"

# --- CPU (1s-Delta aus /proc/stat) ---
read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
sleep 1
read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat

CPU_PCT="$(awk -v u1="$u1" -v n1="$n1" -v s1="$s1" -v i1="$i1" -v w1="$w1" -v q1="$q1" -v sq1="$sq1" -v st1="$st1" \
               -v u2="$u2" -v n2="$n2" -v s2="$s2" -v i2="$i2" -v w2="$w2" -v q2="$q2" -v sq2="$sq2" -v st2="$st2" \
  'BEGIN {
     t1 = u1+n1+s1+i1+w1+q1+sq1+st1; idle1 = i1+w1;
     t2 = u2+n2+s2+i2+w2+q2+sq2+st2; idle2 = i2+w2;
     dt = t2 - t1; di = idle2 - idle1;
     printf "%.1f", (dt > 0 ? ((dt - di) * 100.0 / dt) : 0.0);
   }')"
CPU_CORES="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)"

# --- Load Average ---
read -r LOAD_1M LOAD_5M LOAD_15M _ < /proc/loadavg
LOAD_1M_PER_CORE="$(awk -v l="${LOAD_1M}" -v c="${CPU_CORES}" 'BEGIN { printf "%.2f", (c > 0 ? l / c : 0) }')"

# --- RAM & Swap (/proc/meminfo) ---
read -r MEM_TOTAL_MB MEM_USED_MB MEM_AVAIL_MB MEM_PCT SWAP_USED_MB SWAP_PCT < <(
  awk '
    /^MemTotal:/     { mt = $2 }
    /^MemAvailable:/ { ma = $2; has_ma = 1 }
    /^MemFree:/      { mf = $2 }
    /^Buffers:/      { buf = $2 }
    /^Cached:/       { cac = $2 }
    /^SwapTotal:/    { st = $2 }
    /^SwapFree:/     { sf = $2 }
    END {
      if (!has_ma) ma = mf + buf + cac;
      mu = (mt > ma ? mt - ma : 0);
      mp = (mt > 0 ? (mu * 100.0 / mt) : 0);
      su = (st > sf ? st - sf : 0);
      sp = (st > 0 ? (su * 100.0 / st) : 0);
      printf "%.0f %.0f %.0f %.1f %.0f %.1f\n", mt/1024, mu/1024, ma/1024, mp, su/1024, sp;
    }
  ' /proc/meminfo
)

# --- Root-Dateisystem & Inodes ---
read -r DISK_ROOT_PCT DISK_ROOT_FREE_GB < <(
  df -P -k / | awk 'NR==2 { gsub(/%/, "", $5); printf "%.1f %.2f\n", $5 + 0, $4 / 1048576.0 }'
)
INODE_ROOT_PCT="$(df -P -i / | awk 'NR==2 { gsub(/%/, "", $5); if ($5 ~ /^[0-9]+(\.[0-9]+)?$/) print $5 }')"

# --- Uptime & Prozesse ---
UPTIME_HOURS="$(awk '{ printf "%.2f", $1 / 3600.0 }' /proc/uptime)"
PROCS_TOTAL="$(ps -e --no-headers 2>/dev/null | wc -l | tr -dc '0-9')"
ZOMBIE_PROCS="$(ps -eo stat= 2>/dev/null | awk '$1 ~ /^Z/ { c++ } END { print c+0 }')"
REBOOT_REQUIRED="false"
[[ -f /var/run/reboot-required ]] && REBOOT_REQUIRED="true"

# --- Metriken-JSON zusammenbauen (API-Limit: max. 50 Metriken, 10 KB Body) ---
METRICS_PARTS=()
add_num_metric() {
  local key="$1" val="$2" unit="${3:-}"
  [[ -z "${val}" ]] && return 0
  if [[ -n "${unit}" ]]; then
    METRICS_PARTS+=("\"${key}\":{\"value\":${val},\"unit\":\"$(json_escape "${unit}")\"}")
  else
    METRICS_PARTS+=("\"${key}\":${val}")
  fi
}
add_bool_metric() {
  METRICS_PARTS+=("\"$1\":$2")
}

add_num_metric "cpu_percent" "${CPU_PCT}" "%"
add_num_metric "cpu_cores" "${CPU_CORES}" ""
add_num_metric "load_1m" "${LOAD_1M}" ""
add_num_metric "load_5m" "${LOAD_5M}" ""
add_num_metric "load_15m" "${LOAD_15M}" ""
add_num_metric "load_1m_per_core" "${LOAD_1M_PER_CORE}" ""
add_num_metric "mem_percent" "${MEM_PCT}" "%"
add_num_metric "mem_used_mb" "${MEM_USED_MB}" "MB"
add_num_metric "mem_available_mb" "${MEM_AVAIL_MB}" "MB"
add_num_metric "mem_total_mb" "${MEM_TOTAL_MB}" "MB"
add_num_metric "swap_percent" "${SWAP_PCT}" "%"
add_num_metric "swap_used_mb" "${SWAP_USED_MB}" "MB"
add_num_metric "disk_root_percent" "${DISK_ROOT_PCT}" "%"
add_num_metric "disk_root_free_gb" "${DISK_ROOT_FREE_GB}" "GB"
[[ -n "${INODE_ROOT_PCT}" ]] && add_num_metric "inode_root_percent" "${INODE_ROOT_PCT}" "%"
add_num_metric "uptime_hours" "${UPTIME_HOURS}" "h"
add_num_metric "processes_total" "${PROCS_TOTAL:-0}" ""
add_num_metric "zombie_processes" "${ZOMBIE_PROCS:-0}" ""
add_bool_metric "reboot_required" "${REBOOT_REQUIRED}"

# --- Optionale Zusatz-Mountpoints ---
for mp in ${EXTRA_MOUNTS}; do
  [[ -d "${mp}" ]] || continue
  slug="$(printf '%s' "${mp}" | sed -E 's#^/+##; s#[^a-zA-Z0-9._-]+#_#g; s#^_+|_+$##g' | cut -c1-40)"
  [[ -z "${slug}" ]] && continue
  read -r mp_pct mp_free_gb < <(
    df -P -k "${mp}" | awk 'NR==2 { gsub(/%/, "", $5); printf "%.1f %.2f\n", $5 + 0, $4 / 1048576.0 }'
  )
  add_num_metric "disk_${slug}_percent" "${mp_pct}" "%"
  add_num_metric "disk_${slug}_free_gb" "${mp_free_gb}" "GB"
done

# --- Optional: CPU-Temperatur ---
if [[ -r /sys/class/thermal/thermal_zone0/temp ]]; then
  RAW_TEMP="$(tr -dc '0-9-' < /sys/class/thermal/thermal_zone0/temp)"
  if [[ "${RAW_TEMP}" =~ ^-?[0-9]+$ ]]; then
    CPU_TEMP="$(awk -v t="${RAW_TEMP}" 'BEGIN { printf "%.1f", t / 1000.0 }')"
    add_num_metric "cpu_temp" "${CPU_TEMP}" "°C"
  fi
fi

# --- Optional: Fehlgeschlagene systemd-Units ---
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  FAILED_UNITS="$(systemctl --failed --no-legend --no-pager 2>/dev/null | awk 'NF { c++ } END { print c+0 }')"
  add_num_metric "systemd_failed_units" "${FAILED_UNITS}" ""
fi

# --- Optional: Ausstehende APT-Updates (Debian/Ubuntu) ---
if [[ -x /usr/lib/update-notifier/apt-check ]]; then
  IFS=';' read -r APT_TOTAL APT_SEC < <(/usr/lib/update-notifier/apt-check 2>&1 || true)
  [[ "${APT_TOTAL:-}" =~ ^[0-9]+$ ]] && add_num_metric "apt_updates_pending" "${APT_TOTAL}" ""
  [[ "${APT_SEC:-}" =~ ^[0-9]+$ ]] && add_num_metric "apt_security_updates" "${APT_SEC}" ""
fi

# --- Optional: Docker-Container ---
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  DOCKER_RUNNING="$(docker ps -q 2>/dev/null | wc -l | tr -dc '0-9')"
  DOCKER_UNHEALTHY="$(docker ps -q --filter health=unhealthy 2>/dev/null | wc -l | tr -dc '0-9')"
  add_num_metric "docker_containers_running" "${DOCKER_RUNNING:-0}" ""
  add_num_metric "docker_containers_unhealthy" "${DOCKER_UNHEALTHY:-0}" ""
fi

# --- Optional: Linux Software-RAID (/proc/mdstat) ---
if [[ -r /proc/mdstat ]] && grep -q '^md[0-9]' /proc/mdstat; then
  RAID_DEGRADED="$(grep -cE '\[[U_]*_[U_]*\]' /proc/mdstat || true)"
  add_num_metric "mdraid_degraded" "${RAID_DEGRADED}" ""
fi

# --- Payload & Versand (Token über stdin an curl, nicht in ps sichtbar) ---
END_MS="$(now_ms)"
DURATION_MS=$(( END_MS >= START_MS ? END_MS - START_MS : 0 ))
MESSAGE="$(json_escape "${HOSTNAME_SHORT}: CPU ${CPU_PCT}%, RAM ${MEM_PCT}%, Disk / ${DISK_ROOT_PCT}%, Load ${LOAD_1M}")"

METRICS_JSON="$(IFS=,; printf '%s' "${METRICS_PARTS[*]}")"
PAYLOAD="{\"status\":\"up\",\"message\":\"${MESSAGE}\",\"duration_ms\":${DURATION_MS},\"exit_code\":0,\"run_id\":\"${RUN_ID}\",\"metrics\":{${METRICS_JSON}}}"

# Robuster Versand mit gezielten Retries für transiente Transportfehler
# (u. a. curl 52 Empty reply, 28 SSL/Connect timeout) und HTTP 429/5xx.
# 5 Versuche mit 5/10/20/40 s Backoff überbrücken ~2-2,5 Min. nächtliche Reconnects/Wartungen.
send_heartbeat() {
  local attempt=1 max_attempts="${CURL_MAX_ATTEMPTS}" delay=5 rc=0 http_code="" err_msg="" retryable=0
  local -a curl_opts=()
  if [[ "${CURL_FORCE_IPV4}" == "1" ]]; then
    curl_opts+=(-4)
  fi
  while (( attempt <= max_attempts )); do
    rc=0
    http_code=""
    err_msg="$(curl -fsS --proto '=https' --tlsv1.2 --http1.1 "${curl_opts[@]+"${curl_opts[@]}"}" \
      --connect-timeout "${CURL_CONNECT_TIMEOUT}" --max-time "${CURL_TIMEOUT}" \
      -o /dev/null -w '%{http_code}' \
      -X POST "${HEARTBEAT_URL}" \
      -H "Content-Type: application/json" \
      -H "Accept: application/json" \
      -K - \
      --data-binary "${PAYLOAD}" 2>&1 <<EOF
header = "Authorization: Bearer ${HEARTBEAT_TOKEN}"
EOF
    )" || rc=$?

    if (( rc == 0 )); then
      return 0
    fi

    if [[ "${err_msg}" =~ ([0-9]{3})$ ]]; then
      http_code="${BASH_REMATCH[1]}"
    fi

    retryable=0
    case "${rc}" in
      6|7|28|35|52|56) retryable=1 ;;
      22)
        if [[ "${http_code}" == "429" || "${http_code}" =~ ^5[0-9]{2}$ ]]; then
          retryable=1
        fi
        ;;
    esac

    if (( retryable == 0 || attempt == max_attempts )); then
      printf '[heartbeat] fehlgeschlagen nach %d/%d Versuch(en) (rc=%d): %s\n' "${attempt}" "${max_attempts}" "${rc}" "${err_msg}" >&2
      return "${rc}"
    fi

    sleep "${delay}"
    delay=$(( delay * 2 ))
    attempt=$(( attempt + 1 ))
  done
}

send_heartbeat
