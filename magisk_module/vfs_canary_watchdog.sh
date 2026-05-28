#!/system/bin/sh

STATE_DIR="/data/adb/modules/sentinel"
STATE_FILE="$STATE_DIR/udc_lock_active"
CANARY_FILE="/data/local/tmp/decrypted_keys.db"
LOG_FILE="$STATE_DIR/vfs_canary_watchdog.log"
BUSYBOX="/data/adb/sentinel/bin/busybox"
PID_FILE="$STATE_DIR/vfs_canary_watchdog.pid"
DISABLED_FILE="$STATE_DIR/vfs_canary_disabled"
DAEMON_FLAG="--daemon"

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  exit 1
fi

mkdir -p "$STATE_DIR" /data/local/tmp

if [ -f "$DISABLED_FILE" ]; then
  if [ -f "$PID_FILE" ]; then
    EXISTING_PID="$(cat "$PID_FILE" 2>/dev/null)"
    [ -n "$EXISTING_PID" ] && kill "$EXISTING_PID" 2>/dev/null
    rm -f "$PID_FILE"
  fi
  exit 0
fi

log_event() {
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') $1" >> "$LOG_FILE"
}

seed_canary() {
  if [ ! -f "$CANARY_FILE" ]; then
    dd if=/dev/urandom of="$CANARY_FILE" bs=4096 count=1 >/dev/null 2>&1
    chmod 0600 "$CANARY_FILE" 2>/dev/null
    chown root:root "$CANARY_FILE" 2>/dev/null
    log_event "VFS canary seeded"
  fi
}

trigger_lockdown() {
  mkdir -p "$STATE_DIR"
  printf '%s\n' "vfs canary access observed" > "$STATE_FILE"
  chmod 0600 "$STATE_FILE" 2>/dev/null
  setprop sys.usb.config none
  setprop persist.sys.usb.config none
  stop adbd 2>/dev/null
  log_event "VFS canary access observed; BFU USB defense armed"
}

watch_with_busybox_inotifyd() {
  HANDLER="$STATE_DIR/vfs_canary_handler.sh"
  cat > "$HANDLER" <<'EOF'
#!/system/bin/sh
STATE_DIR="/data/adb/modules/sentinel"
STATE_FILE="$STATE_DIR/udc_lock_active"
LOG_FILE="$STATE_DIR/vfs_canary_watchdog.log"
mkdir -p "$STATE_DIR"
printf '%s\n' "vfs canary access observed" > "$STATE_FILE"
chmod 0600 "$STATE_FILE" 2>/dev/null
setprop sys.usb.config none
setprop persist.sys.usb.config none
stop adbd 2>/dev/null
echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') VFS canary access observed; BFU USB defense armed" >> "$LOG_FILE"
EOF
  chmod 0700 "$HANDLER"
  "$BUSYBOX" inotifyd "$HANDLER" "$CANARY_FILE":ar 2>/dev/null
}

watch_with_toybox_inotifyd() {
  BUSYBOX="toybox"
  watch_with_busybox_inotifyd
}

run_daemon() {
  echo "$$" > "$PID_FILE"
  seed_canary

  if [ -x "$BUSYBOX" ]; then
    log_event "VFS canary watcher started with bundled busybox inotifyd"
    watch_with_busybox_inotifyd
  elif command -v busybox >/dev/null 2>&1; then
    BUSYBOX="$(command -v busybox)"
    log_event "VFS canary watcher started with system busybox inotifyd"
    watch_with_busybox_inotifyd
  elif toybox inotifyd --help >/dev/null 2>&1; then
    log_event "VFS canary watcher started with toybox inotifyd fallback"
    watch_with_toybox_inotifyd
  else
    log_event "VFS canary watcher unavailable: busybox inotifyd absent"
    rm -f "$PID_FILE"
    exit 1
  fi
}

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
