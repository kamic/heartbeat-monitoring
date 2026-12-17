#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – QNAP QTS Metrik- & Update-Agent (Custom JSON API)
# ==============================================================================
# Erfasst relevante System-, Hardware-, Speicher-, RAID- und Update-Metriken
# eines QNAP-NAS (QTS, auch QuTS-hero-kompatibel) über QNAP-eigene Tools
# (`getsysinfo`, `getcfg`, QTS App-Center-XML) und sendet sie per HTTPS POST an
# `POST /api/v1/heartbeat` (Authorization: Bearer <token>).
#
# Abhängigkeiten: Nur QNAP-Bordmittel (bash, awk, df, curl, getsysinfo, getcfg).
# Kein jq, kein Python, keine GNU-only-Flags (BusyBox-kompatibel).
#
# Einrichtung auf QNAP QTS (persistent über Reboots!):
#   Hinweis: /etc und /usr/local/bin liegen bei QTS im RAM-Disk und werden
#   beim Neustart gelöscht. Skript & Env-Datei daher auf dem Daten-Volume
#   oder in /etc/config/ (Symlink auf /mnt/HDA_ROOT/.config) ablegen!
#
#   1. Verzeichnis anlegen & Skript kopieren:
#      mkdir -p /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor
#      cp qnap-heartbeat-metrics.sh /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/
#      chmod 700 /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/qnap-heartbeat-metrics.sh
#
#   2. Geschützte Env-Datei anlegen (chmod 600):
#      cat <<'EOF' > /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env
#      HEARTBEAT_URL="https://hb.example.at/api/v1/heartbeat"
#      HEARTBEAT_TOKEN="<DEVICE_PING_TOKEN>"
#      # Optional: zusätzliche Mountpoints (leerzeichengetrennt)
#      # EXTRA_MOUNTS="/share/USB_BACKUP"
#      # Optional: Update-Prüfung (Standard: 1 = aktiv, Cache-Intervall 6 Stunden)
#      # ENABLE_UPDATE_CHECK=1
#      # UPDATE_CHECK_INTERVAL_HOURS=6
#      EOF
#      chmod 600 /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env
#
#   3. Persistenter QNAP-Cronjob (/etc/config/crontab – läuft als admin/root):
#      echo '*/5 * * * * /bin/bash /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/qnap-heartbeat-metrics.sh >/dev/null 2>&1' | sudo tee -a /etc/config/crontab >/dev/null
#      sudo crontab /etc/config/crontab && sudo /etc/init.d/crond.sh restart
#      # Manueller Test per SSH ebenfalls mit sudo (für getsysinfo-Sensoren/SMART):
#      # sudo /bin/bash /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/qnap-heartbeat-metrics.sh
#
#   Empfohlene Schwellwertregeln im Dashboard:
#     - hdd_smart_errors > 0           -> DOWN
#     - mdraid_degraded > 0            -> DOWN
#     - hdd_temp_max >= 50             -> WARNING
#     - cpu_temp >= 75                 -> WARNING
#     - sys_fan_min_rpm < 500          -> WARNING
#     - qnap_fw_update_available == true -> WARNING
#     - qnap_qpkg_updates_pending > 0  -> WARNING
# ==============================================================================

set -euo pipefail
export LC_ALL=C
export PATH="/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin:/opt/bin:${PATH:-}"
umask 077

# Konfiguration aus persistenter, geschützter Env-Datei laden (chmod 600)
if [[ -n "${HEARTBEAT_CONFIG:-}" ]]; then
  CONFIG_FILE="${HEARTBEAT_CONFIG}"
elif [[ -r /share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env ]]; then
  CONFIG_FILE="/share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/heartbeat-monitor.env"
else
  CONFIG_FILE="/etc/config/heartbeat-monitor.env"
fi

if [[ -r "${CONFIG_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${CONFIG_FILE}"
fi

: "${HEARTBEAT_URL:?HEARTBEAT_URL muss gesetzt sein (z. B. https://hb.example.at/api/v1/heartbeat)}"
: "${HEARTBEAT_TOKEN:?HEARTBEAT_TOKEN muss gesetzt sein}"

EXTRA_MOUNTS="${EXTRA_MOUNTS:-}"
CURL_TIMEOUT="${CURL_TIMEOUT:-30}"
CURL_CONNECT_TIMEOUT="${CURL_CONNECT_TIMEOUT:-15}"
CURL_MAX_ATTEMPTS="${CURL_MAX_ATTEMPTS:-5}"
CURL_FORCE_IPV4="${CURL_FORCE_IPV4:-0}"
ENABLE_UPDATE_CHECK="${ENABLE_UPDATE_CHECK:-1}"
UPDATE_CHECK_INTERVAL_HOURS="${UPDATE_CHECK_INTERVAL_HOURS:-6}"
STATE_DIR="${STATE_DIR:-/var/run/heartbeat-qnap-metrics}"
UPDATE_CACHE_FILE="${UPDATE_CACHE_FILE:-${STATE_DIR}/updates.cache}"
LOCK_DIR="${LOCK_DIR:-${STATE_DIR}/metrics.lock}"

ensure_state_dir() {
  if [[ -L "${STATE_DIR}" ]]; then
    echo "Fehler: STATE_DIR darf kein Symlink sein: ${STATE_DIR}" >&2
    exit 1
  fi
  mkdir -p -m 700 "${STATE_DIR}"
  chmod 700 "${STATE_DIR}" 2>/dev/null || true
}

ensure_state_dir

# --- BusyBox-sicherer Lock (kein flock auf QTS erforderlich) ---
acquire_lock() {
  if mkdir "${LOCK_DIR}" 2>/dev/null; then
    printf '%s\n' "$$" > "${LOCK_DIR}/pid"
    return 0
  fi

  # Verwaisten Lock aufräumen (tote PID oder älter als 10 Minuten)
  local stale=0
  if [[ -r "${LOCK_DIR}/pid" ]]; then
    local old_pid
    old_pid="$(tr -dc '0-9' < "${LOCK_DIR}/pid" || true)"
    if [[ -n "${old_pid}" ]] && ! kill -0 "${old_pid}" 2>/dev/null; then
      stale=1
    fi
  fi
  if [[ "${stale}" -eq 0 ]] && [[ -n "$(find "${LOCK_DIR}" -maxdepth 0 -mmin +10 2>/dev/null || true)" ]]; then
    stale=1
  fi

  if [[ "${stale}" -eq 1 ]]; then
    rm -rf "${LOCK_DIR}"
    if mkdir "${LOCK_DIR}" 2>/dev/null; then
      printf '%s\n' "$$" > "${LOCK_DIR}/pid"
      return 0
    fi
  fi

  return 1
}

cleanup() {
  rm -rf "${LOCK_DIR}" 2>/dev/null || true
}

if ! acquire_lock; then
  exit 0
fi
trap cleanup EXIT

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

extract_first_number() {
  printf '%s' "$1" | awk 'match($0, /-?[0-9]+(\.[0-9]+)?/) { print substr($0, RSTART, RLENGTH); exit }'
}

START_MS="$(now_ms)"
RUN_ID="qnap-$(date -u +%Y%m%d-%H%M%S)"
HOSTNAME_SHORT="$(hostname 2>/dev/null | cut -d. -f1 || echo 'qnap')"
[[ -z "${HOSTNAME_SHORT}" ]] && HOSTNAME_SHORT="qnap"

# --- QNAP Modell & QTS-Version via getcfg ---
QNAP_MODEL=""
QNAP_INTERNAL_MODEL=""
QNAP_FW_VERSION=""
QNAP_FW_BUILD=""
if command -v getcfg >/dev/null 2>&1; then
  QNAP_MODEL="$(getcfg System "Model" 2>/dev/null | tr -d '\r\n' || true)"
  QNAP_INTERNAL_MODEL="$(getcfg System "Internal Model" 2>/dev/null | tr -d '\r\n' || true)"
  QNAP_FW_VERSION="$(getcfg System "Version" 2>/dev/null | tr -d '\r\n' || true)"
  QNAP_FW_BUILD="$(getcfg System "Build Number" 2>/dev/null | tr -d '\r\n' || true)"
fi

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
CPU_CORES="$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)"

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

# --- Uptime ---
UPTIME_HOURS="$(awk '{ printf "%.2f", $1 / 3600.0 }' /proc/uptime)"

# --- Metriken-JSON zusammenbauen (API-Limit: max. 50 Metriken, 10 KB Body) ---
METRICS_PARTS=()
METRIC_COUNT=0
MAX_METRICS=48

add_num_metric() {
  local key="$1" val="$2" unit="${3:-}"
  [[ -z "${val}" ]] && return 0
  (( METRIC_COUNT >= MAX_METRICS )) && return 0
  if [[ -n "${unit}" ]]; then
    METRICS_PARTS+=("\"${key}\":{\"value\":${val},\"unit\":\"$(json_escape "${unit}")\"}")
  else
    METRICS_PARTS+=("\"${key}\":${val}")
  fi
  METRIC_COUNT=$(( METRIC_COUNT + 1 ))
}

add_bool_metric() {
  local key="$1" val="$2"
  (( METRIC_COUNT >= MAX_METRICS )) && return 0
  METRICS_PARTS+=("\"${key}\":${val}")
  METRIC_COUNT=$(( METRIC_COUNT + 1 ))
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
add_num_metric "uptime_hours" "${UPTIME_HOURS}" "h"

# --- QNAP Hardware-Sensoren & Laufwerke via getsysinfo ---
CPU_TEMP=""
SYS_TEMP=""
HDD_TEMP_MAX=""
HDD_COUNT=0
HDD_SMART_ERRORS=0

if command -v getsysinfo >/dev/null 2>&1; then
  RAW_CPU_TMP="$(getsysinfo cputmp 2>/dev/null || true)"
  CPU_TEMP="$(extract_first_number "${RAW_CPU_TMP}")"
  [[ -n "${CPU_TEMP}" ]] && add_num_metric "cpu_temp" "${CPU_TEMP}" "°C"

  RAW_SYS_TMP="$(getsysinfo systmp 2>/dev/null || true)"
  SYS_TEMP="$(extract_first_number "${RAW_SYS_TMP}")"
  [[ -n "${SYS_TEMP}" ]] && add_num_metric "sys_temp" "${SYS_TEMP}" "°C"

  # Systemlüfter (Minimum-RPM über alle vorhandenen Lüfter)
  FAN_NUM="$(getsysinfo sysfannum 2>/dev/null | tr -dc '0-9' || true)"
  if [[ "${FAN_NUM}" =~ ^[0-9]+$ ]] && (( FAN_NUM > 0 )); then
    FAN_MIN_RPM=""
    for (( i = 1; i <= FAN_NUM; i++ )); do
      RAW_FAN="$(getsysinfo sysfan "${i}" 2>/dev/null || true)"
      FAN_RPM="$(extract_first_number "${RAW_FAN}")"
      if [[ "${FAN_RPM}" =~ ^[0-9]+$ ]]; then
        if [[ -z "${FAN_MIN_RPM}" ]] || (( FAN_RPM < FAN_MIN_RPM )); then
          FAN_MIN_RPM="${FAN_RPM}"
        fi
      fi
    done
    [[ -n "${FAN_MIN_RPM}" ]] && add_num_metric "sys_fan_min_rpm" "${FAN_MIN_RPM}" "RPM"
  fi

  # Festplatten / SSDs (Anzahl, max. Temperatur, SMART-Status)
  HD_NUM="$(getsysinfo hdnum 2>/dev/null | tr -dc '0-9' || true)"
  if [[ "${HD_NUM}" =~ ^[0-9]+$ ]] && (( HD_NUM > 0 )); then
    for (( i = 1; i <= HD_NUM; i++ )); do
      HD_STATUS="$(getsysinfo hdstatus "${i}" 2>/dev/null | tr -dc '0-9-' || true)"
      # -5 / leer bedeutet nicht bestückter Schacht
      if [[ "${HD_STATUS}" == "-5" || -z "${HD_STATUS}" ]]; then
        continue
      fi
      HDD_COUNT=$(( HDD_COUNT + 1 ))

      RAW_HD_TMP="$(getsysinfo hdtmp "${i}" 2>/dev/null || true)"
      HD_TMP="$(extract_first_number "${RAW_HD_TMP}")"
      if [[ "${HD_TMP}" =~ ^-?[0-9]+$ ]]; then
        if [[ -z "${HDD_TEMP_MAX}" ]] || (( HD_TMP > HDD_TEMP_MAX )); then
          HDD_TEMP_MAX="${HD_TMP}"
        fi
      fi

      HD_SMART="$(getsysinfo hdsmart "${i}" 2>/dev/null | tr '[:lower:]' '[:upper:]' | tr -d '\r\n ' || true)"
      if [[ -n "${HD_SMART}" && "${HD_SMART}" != "GOOD" && "${HD_SMART}" != "NORMAL" ]]; then
        HDD_SMART_ERRORS=$(( HDD_SMART_ERRORS + 1 ))
      fi
    done

    add_num_metric "hdd_count" "${HDD_COUNT}" ""
    [[ -n "${HDD_TEMP_MAX}" ]] && add_num_metric "hdd_temp_max" "${HDD_TEMP_MAX}" "°C"
    add_num_metric "hdd_smart_errors" "${HDD_SMART_ERRORS}" ""
  fi
fi

# Fallback CPU-Temperatur über /sys/class/thermal falls getsysinfo keinen Wert liefert
if [[ -z "${CPU_TEMP}" && -r /sys/class/thermal/thermal_zone0/temp ]]; then
  RAW_TEMP="$(tr -dc '0-9-' < /sys/class/thermal/thermal_zone0/temp)"
  if [[ "${RAW_TEMP}" =~ ^-?[0-9]+$ ]]; then
    CPU_TEMP="$(awk -v t="${RAW_TEMP}" 'BEGIN { printf "%.1f", t / 1000.0 }')"
    add_num_metric "cpu_temp" "${CPU_TEMP}" "°C"
  fi
fi

# --- QNAP Daten-Volumes (automatisch erkannt) + optionale EXTRA_MOUNTS ---
SEEN_VOLUMES=" "
VOL_SUMMARY=""
collect_mount_metrics() {
  local mp="$1"
  [[ -d "${mp}" ]] || return 0
  # Dubletten vermeiden
  case "${SEEN_VOLUMES}" in
    *" ${mp} "*) return 0 ;;
  esac
  SEEN_VOLUMES="${SEEN_VOLUMES}${mp} "

  local slug
  slug="$(printf '%s' "${mp}" | sed -e 's#^/share/##' -e 's#^/*##' -e 's#[^a-zA-Z0-9._-]#_#g' -e 's#^_*##' -e 's#_*$##' | tr '[:upper:]' '[:lower:]' | cut -c1-36)"
  [[ -z "${slug}" ]] && return 0

  local mp_pct="" mp_free_gb=""
  read -r mp_pct mp_free_gb < <(
    df -k "${mp}" 2>/dev/null | awk '
      NR==2 && NF>=5 { gsub(/%/, "", $5); printf "%.1f %.2f\n", $5 + 0, $4 / 1048576.0; exit }
      NR==3 && NF>=4 { gsub(/%/, "", $4); printf "%.1f %.2f\n", $4 + 0, $3 / 1048576.0; exit }
    ' || true
  )
  if [[ -n "${mp_pct}" && -n "${mp_free_gb}" ]]; then
    add_num_metric "disk_${slug}_percent" "${mp_pct}" "%"
    add_num_metric "disk_${slug}_free_gb" "${mp_free_gb}" "GB"
    if [[ -z "${VOL_SUMMARY}" ]]; then
      VOL_SUMMARY="${slug} ${mp_pct}%"
    fi
  fi
}

# Aktive QNAP-Volumes aus /proc/mounts erkennen (/share/CACHEDEV*_DATA, /share/MD*_DATA, /share/ZFS*_DATA)
if [[ -r /proc/mounts ]]; then
  while IFS= read -r mp; do
    [[ -n "${mp}" ]] && collect_mount_metrics "${mp}"
  done < <(awk '$2 ~ /^\/share\/(CACHEDEV|MD|ZFS)[0-9]+_DATA$/ { print $2 }' /proc/mounts | sort -u)
fi

for mp in ${EXTRA_MOUNTS}; do
  collect_mount_metrics "${mp}"
done

# --- Linux Software-RAID (/proc/mdstat) & optional ZFS (QuTS hero) ---
# Hinweis QNAP QTS: Interne System-Arrays (md9, md13) reservieren 32-128 Slots
# (z. B. [128/4] [UUUU____...]) und gelten daher nur bei "(F)"-Membern oder
# inactive-Status als degradiert, nicht wegen leerer Slots.
RAID_DEGRADED=""
if [[ -r /proc/mdstat ]] && grep -q '^md[0-9]' /proc/mdstat; then
  RAID_DEGRADED="$(awk '
    /^md[0-9]+[[:space:]]*:/ {
      md = $1
      sub(/:$/, "", md)
      is_sys = (md == "md9" || md == "md13")
      degraded = 0
      if ($0 ~ /\(F\)/ || $0 ~ /inactive/) {
        degraded = 1
      }
      next
    }
    md != "" && /\[[U_]+\]/ {
      if (!is_sys && $0 ~ /\[[U_]*_[U_]*\]/) {
        degraded = 1
      }
      if (degraded) {
        count++
      }
      md = ""
    }
    END { print count + 0 }
  ' /proc/mdstat)"
  add_num_metric "mdraid_degraded" "${RAID_DEGRADED}" ""
fi

if command -v zpool >/dev/null 2>&1; then
  ZPOOL_DEGRADED="$(zpool list -H -o health 2>/dev/null | awk '$1 != "ONLINE" && NF { c++ } END { print c+0 }')"
  add_num_metric "zpool_degraded" "${ZPOOL_DEGRADED}" ""
fi

# --- Optional: Container Station (Docker) ---
DOCKER_BIN=""
if command -v docker >/dev/null 2>&1; then
  DOCKER_BIN="docker"
elif [[ -x /share/CACHEDEV1_DATA/.qpkg/container-station/bin/docker ]]; then
  DOCKER_BIN="/share/CACHEDEV1_DATA/.qpkg/container-station/bin/docker"
fi

if [[ -n "${DOCKER_BIN}" ]] && "${DOCKER_BIN}" info >/dev/null 2>&1; then
  DOCKER_RUNNING="$("${DOCKER_BIN}" ps -q 2>/dev/null | wc -l | tr -dc '0-9')"
  DOCKER_UNHEALTHY="$("${DOCKER_BIN}" ps -q --filter health=unhealthy 2>/dev/null | wc -l | tr -dc '0-9')"
  add_num_metric "docker_containers_running" "${DOCKER_RUNNING:-0}" ""
  add_num_metric "docker_containers_unhealthy" "${DOCKER_UNHEALTHY:-0}" ""
fi

# --- QNAP Update-Prüfung (Firmware & QPKG-Apps, gecacht & rein lesend) ---
FW_UPDATE_AVAILABLE=""
FW_LATEST_VERSION=""
QPKG_UPDATES_PENDING=""

check_qnap_updates() {
  local now_ts cache_ts max_age_sec
  now_ts="$(date +%s)"
  max_age_sec=$(( UPDATE_CHECK_INTERVAL_HOURS * 3600 ))

  if [[ -r "${UPDATE_CACHE_FILE}" ]]; then
    cache_ts="$(awk -F= '$1=="checked_at" { print $2; exit }' "${UPDATE_CACHE_FILE}" 2>/dev/null | tr -dc '0-9' || true)"
    if [[ "${cache_ts}" =~ ^[0-9]+$ ]] && (( now_ts - cache_ts < max_age_sec )); then
      FW_UPDATE_AVAILABLE="$(awk -F= '$1=="fw_update_available" { print $2; exit }' "${UPDATE_CACHE_FILE}" 2>/dev/null || true)"
      FW_LATEST_VERSION="$(awk -F= '$1=="fw_latest_version" { print $2; exit }' "${UPDATE_CACHE_FILE}" 2>/dev/null || true)"
      QPKG_UPDATES_PENDING="$(awk -F= '$1=="qpkg_updates_pending" { print $2; exit }' "${UPDATE_CACHE_FILE}" 2>/dev/null || true)"
      return 0
    fi
  fi

  local fw_avail="false" fw_latest="" qpkg_cnt=""

  # 1) QTS Firmware-Update-Status (read-only über offizielle URL aus /etc/config/uLinux.conf)
  local fw_xml_url=""
  if [[ -r /etc/config/uLinux.conf ]]; then
    fw_xml_url="$(awk -F= '
      /^[[:space:]]*QTS Live Update XML[[:space:]]*=/ {
        v = $2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit
      }
    ' /etc/config/uLinux.conf 2>/dev/null | tr -d '\r\n' || true)"
    if [[ -z "${fw_xml_url}" ]]; then
      fw_xml_url="$(awk -F= '
        /^[[:space:]]*QTS Auto Update XML[[:space:]]*=/ {
          v = $2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit
        }
      ' /etc/config/uLinux.conf 2>/dev/null | tr -d '\r\n' || true)"
    fi
  fi

  # Strikte Allowlist-Prüfung auf offizielle QNAP-HTTPS-Update-URL
  if [[ -n "${fw_xml_url}" && ! "${fw_xml_url}" =~ ^https://update\.qnap\.com/[A-Za-z0-9._-]+\.xml$ ]]; then
    fw_xml_url=""
  fi

  if [[ -n "${fw_xml_url}" && -n "${QNAP_FW_BUILD}" && -n "${QNAP_INTERNAL_MODEL:-${QNAP_MODEL}}" ]]; then
    local fw_xml
    fw_xml="$(curl -fsS --proto '=https' --tlsv1.2 --http1.1 --connect-timeout 5 --max-time 10 \
      "${fw_xml_url}" 2>/dev/null || true)"
    if [[ -n "${fw_xml}" ]]; then
      local target_model="${QNAP_INTERNAL_MODEL:-${QNAP_MODEL}}"
      local alt_model="${QNAP_MODEL}"
      local remote_info remote_ver remote_build
      remote_info="$(printf '%s\n' "${fw_xml}" | awk -v m1="${target_model}" -v m2="${alt_model}" '
        /<modelName>/ {
          line = $0; gsub(/.*<modelName>|<\/modelName>.*/, "", line);
          in_model = (line == m1 || (m2 != "" && line == m2));
        }
        /<\/model>/ { in_model = 0 }
        in_model && /<version>/ {
          v = $0; gsub(/.*<version>|<\/version>.*/, "", v);
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", v);
        }
        in_model && /<build>/ {
          b = $0; gsub(/.*<build>|<\/build>.*/, "", b);
          gsub(/[^0-9]/, "", b);
          if (b ~ /^[0-9]+$/) { print v "|" b; exit }
        }
      ')"
      if [[ -n "${remote_info}" ]]; then
        remote_ver="${remote_info%%|*}"
        remote_build="${remote_info#*|}"
        if [[ "${remote_build}" =~ ^[0-9]+$ && "${QNAP_FW_BUILD}" =~ ^[0-9]+$ ]]; then
          if (( 10#${remote_build} > 10#${QNAP_FW_BUILD} )); then
            fw_avail="true"
            fw_latest="${remote_ver}"
          fi
        fi
      fi
    fi
  fi

  # 2) App-Center / QPKG-Updates (rein lokaler Abgleich /etc/config/qpkg.conf vs. QTS-App-Center-XML)
  local qpkg_xml=""
  for candidate in \
    /home/httpd/RSS/rssdoc/qpkgcenter_ger.xml \
    /home/httpd/RSS/rssdoc/qpkgcenter_eng.xml \
    /tmp/rssdoc/qpkgcenter_ger.xml \
    /tmp/rssdoc/qpkgcenter_eng.xml; do
    if [[ -r "${candidate}" && -s "${candidate}" ]]; then
      qpkg_xml="${candidate}"
      break
    fi
  done

  if [[ -n "${qpkg_xml}" && -r /etc/config/qpkg.conf ]]; then
    qpkg_cnt="$(awk '
      function ver_gt(a, b,    na, nb, pa, pb, i, m, va, vb) {
        na = split(a, pa, /[^0-9]+/)
        nb = split(b, pb, /[^0-9]+/)
        m = (na > nb ? na : nb)
        for (i = 1; i <= m; i++) {
          va = (i <= na && pa[i] != "" ? pa[i] + 0 : 0)
          vb = (i <= nb && pb[i] != "" ? pb[i] + 0 : 0)
          if (va > vb) return 1
          if (va < vb) return 0
        }
        return 0
      }
      FNR == NR {
        if ($0 ~ /^\[[^]]+\]/) {
          sec = $0
          gsub(/^\[|\][[:space:]\r]*$/, "", sec)
          next
        }
        if (sec != "" && $0 ~ /^[[:space:]]*Version[[:space:]]*=/) {
          v = $0
          sub(/^[^=]*=[[:space:]]*/, "", v)
          gsub(/[[:space:]\r]+$/, "", v)
          if (v != "") installed[sec] = v
        }
        next
      }
      /<item>/ { app_name = ""; app_ver = "" }
      /<internalName>/ {
        n = $0
        gsub(/.*<internalName>|<\/internalName>.*/, "", n)
        gsub(/<!\[CDATA\[|\]\]>/, "", n)
        gsub(/^[[:space:]\r]+|[[:space:]\r]+$/, "", n)
        app_name = n
      }
      /<version>/ {
        v = $0
        gsub(/.*<version>|<\/version>.*/, "", v)
        gsub(/<!\[CDATA\[|\]\]>/, "", v)
        gsub(/^[[:space:]\r]+|[[:space:]\r]+$/, "", v)
        if (app_ver == "") app_ver = v
      }
      /<\/item>/ {
        if (app_name != "" && app_ver != "" && (app_name in installed)) {
          if (ver_gt(app_ver, installed[app_name]) && !(app_name in counted)) {
            counted[app_name] = 1
            pending++
          }
        }
        app_name = ""; app_ver = ""
      }
      END { print pending + 0 }
    ' /etc/config/qpkg.conf "${qpkg_xml}" 2>/dev/null || true)"
  fi

  FW_UPDATE_AVAILABLE="${fw_avail}"
  FW_LATEST_VERSION="${fw_latest}"
  QPKG_UPDATES_PENDING="${qpkg_cnt}"

  # Cache atomar schreiben (sichere Temp-Datei im geschützten STATE_DIR)
  local tmp_cache=""
  if command -v mktemp >/dev/null 2>&1; then
    tmp_cache="$(mktemp "${STATE_DIR}/updates.tmp.XXXXXX" 2>/dev/null || true)"
  fi
  if [[ -z "${tmp_cache}" ]]; then
    tmp_cache="${STATE_DIR}/updates.tmp.$$"
  fi
  (
    umask 077
    {
      printf 'checked_at=%s\n' "${now_ts}"
      printf 'fw_update_available=%s\n' "${FW_UPDATE_AVAILABLE}"
      printf 'fw_latest_version=%s\n' "${FW_LATEST_VERSION}"
      printf 'qpkg_updates_pending=%s\n' "${QPKG_UPDATES_PENDING}"
    } > "${tmp_cache}"
  ) 2>/dev/null && mv -f "${tmp_cache}" "${UPDATE_CACHE_FILE}" 2>/dev/null || rm -f "${tmp_cache}" 2>/dev/null || true
}

if [[ "${ENABLE_UPDATE_CHECK}" == "1" ]]; then
  check_qnap_updates
  if [[ "${FW_UPDATE_AVAILABLE}" == "true" || "${FW_UPDATE_AVAILABLE}" == "false" ]]; then
    add_bool_metric "qnap_fw_update_available" "${FW_UPDATE_AVAILABLE}"
  fi
  if [[ "${QPKG_UPDATES_PENDING}" =~ ^[0-9]+$ ]]; then
    add_num_metric "qnap_qpkg_updates_pending" "${QPKG_UPDATES_PENDING}" ""
  fi
fi

# --- Payload & Versand (Token über stdin an curl, nicht in ps sichtbar) ---
END_MS="$(now_ms)"
DURATION_MS=$(( END_MS >= START_MS ? END_MS - START_MS : 0 ))

MSG_PREFIX="${HOSTNAME_SHORT}"
if [[ -n "${QNAP_MODEL}" && -n "${QNAP_FW_VERSION}" ]]; then
  MSG_PREFIX="${HOSTNAME_SHORT} (${QNAP_MODEL}, QTS ${QNAP_FW_VERSION})"
elif [[ -n "${QNAP_FW_VERSION}" ]]; then
  MSG_PREFIX="${HOSTNAME_SHORT} (QTS ${QNAP_FW_VERSION})"
fi

MSG_TEXT="${MSG_PREFIX}: CPU ${CPU_PCT}%, RAM ${MEM_PCT}%, Load ${LOAD_1M}"
[[ -n "${VOL_SUMMARY}" ]] && MSG_TEXT="${MSG_TEXT}, Vol ${VOL_SUMMARY}"
[[ -n "${HDD_TEMP_MAX}" ]] && MSG_TEXT="${MSG_TEXT}, HDD max ${HDD_TEMP_MAX}°C"
if [[ "${FW_UPDATE_AVAILABLE}" == "true" ]]; then
  if [[ -n "${FW_LATEST_VERSION}" ]]; then
    MSG_TEXT="${MSG_TEXT}, FW-Update ${FW_LATEST_VERSION} verfügbar"
  else
    MSG_TEXT="${MSG_TEXT}, FW-Update verfügbar"
  fi
fi
if [[ "${QPKG_UPDATES_PENDING}" =~ ^[0-9]+$ ]] && (( QPKG_UPDATES_PENDING > 0 )); then
  MSG_TEXT="${MSG_TEXT}, ${QPKG_UPDATES_PENDING} App-Update(s)"
fi

MESSAGE="$(json_escape "${MSG_TEXT}")"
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
