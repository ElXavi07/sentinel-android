#!/system/bin/sh

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  exit 1
fi

LOG_FILE="/data/adb/modules/sentinel/core_dump_suppression.log"
DISABLED_FILE="/data/adb/modules/sentinel/core_dump_disabled"
mkdir -p /data/adb/modules/sentinel

[ -f "$DISABLED_FILE" ] && exit 0

log_event() {
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') $1" >> "$LOG_FILE"
}

echo 0 > /proc/sys/kernel/core_pattern 2>/dev/null || log_event "core_pattern write denied"
ulimit -c 0 2>/dev/null || log_event "core ulimit write denied"
echo 1 > /proc/sys/kernel/panic 2>/dev/null || log_event "kernel panic policy write denied"
echo 0 > /proc/sys/kernel/core_uses_pid 2>/dev/null

log_event "Core dump suppression policy applied"
exit 0
