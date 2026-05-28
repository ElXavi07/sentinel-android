#!/system/bin/sh

STATE_FILE="/data/adb/modules/sentinel/udc_lock_active"
STATE_DIR="/data/adb/modules/sentinel"
LOG_FILE="$STATE_DIR/udc_bfu_lockdown.log"
PID_FILE="$STATE_DIR/udc_bfu_lockdown.pid"
DAEMON_FLAG="--daemon"
INTERVAL_SECONDS=2

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  exit 1
fi

log_event() {
  mkdir -p "$STATE_DIR"
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') $1" >> "$LOG_FILE"
}

sever_usb_data_pipeline() {
  setprop sys.usb.config none
  setprop persist.sys.usb.config none
  stop adbd 2>/dev/null
}

suppress_badusb_host_mode() {
  if [ -e /sys/class/typec/port0/data_role ]; then
    echo device > /sys/class/typec/port0/data_role 2>/dev/null
    echo sink > /sys/class/typec/port0/data_role 2>/dev/null
  fi

  if [ -e /sys/class/typec/port0/power_role ]; then
    echo sink > /sys/class/typec/port0/power_role 2>/dev/null
    echo 0 > /sys/class/typec/port0/power_role 2>/dev/null
  fi

  for role_file in /sys/class/usb_role/*/role; do
    [ -e "$role_file" ] || continue
    echo device > "$role_file" 2>/dev/null
    echo none > "$role_file" 2>/dev/null
  done
}

run_daemon() {
  mkdir -p "$STATE_DIR"
  echo "$$" > "$PID_FILE"
  log_event "BFU USB data-pipeline suppression daemon started"

  while [ -f "$STATE_FILE" ]; do
    sever_usb_data_pipeline
    suppress_badusb_host_mode
    sleep "$INTERVAL_SECONDS"
  done

  rm -f "$PID_FILE"
  log_event "BFU USB data-pipeline suppression daemon stopped; state file absent"
  exit 0
}

[ -f "$STATE_FILE" ] || exit 0

if [ "$1" = "$DAEMON_FLAG" ]; then
  run_daemon
fi

if [ -f "$PID_FILE" ]; then
  EXISTING_PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$EXISTING_PID" ] && kill -0 "$EXISTING_PID" 2>/dev/null; then
    exit 0
  fi
fi

(
  exec "$0" "$DAEMON_FLAG"
) >/dev/null 2>&1 &

exit 0
