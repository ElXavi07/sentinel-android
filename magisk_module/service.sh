#!/system/bin/sh
# =============================================================================
# Sentinel Privacy — Duress Reboot Guard
# service.sh runs as root after the Android framework is up (Magisk stage 3).
#
# Purpose: if duress was active before this reboot (e.g. attacker forced a
# restart), automatically switch back to the decoy user before anyone can
# interact with user 0. This is the earliest possible hook — it runs before
# the Java BootReceiver and before any user interaction.
# =============================================================================

MODDIR=${0%/*}

if [ -x "$MODDIR/udc_bfu_lockdown.sh" ]; then
  "$MODDIR/udc_bfu_lockdown.sh"
fi

if [ -x "$MODDIR/core_dump_suppression.sh" ]; then
  "$MODDIR/core_dump_suppression.sh"
fi

if [ -x "$MODDIR/vfs_canary_watchdog.sh" ]; then
  "$MODDIR/vfs_canary_watchdog.sh"
fi

# Root-readable state is preferred because app filesDir is credential-encrypted
# and unavailable before the owner unlocks user 0.
ROOT_STATE_DIR="/data/adb/modules/sentinel"

# App data directory legacy fallback (try both common paths)
APP_DATA="/data/data/com.borderprivacy.security/files"
APP_DATA_ALT="/data/user/0/com.borderprivacy.security/files"

MARKER=""
UID_FILE=""

if [ -f "$ROOT_STATE_DIR/duress_active" ]; then
    MARKER="$ROOT_STATE_DIR/duress_active"
    UID_FILE="$ROOT_STATE_DIR/decoy_uid"
elif [ -f "$APP_DATA/duress_active" ]; then
    MARKER="$APP_DATA/duress_active"
    UID_FILE="$APP_DATA/decoy_uid"
elif [ -f "$APP_DATA_ALT/duress_active" ]; then
    MARKER="$APP_DATA_ALT/duress_active"
    UID_FILE="$APP_DATA_ALT/decoy_uid"
fi

# No marker file — duress was not active, normal boot
[ -z "$MARKER" ] && exit 0

# Read the stored decoy user ID
DECOY_UID=""
[ -f "$UID_FILE" ] && DECOY_UID=$(cat "$UID_FILE" 2>/dev/null | tr -d '[:space:]')

# Validate: must be a positive integer
if [ -z "$DECOY_UID" ] || ! echo "$DECOY_UID" | grep -qE '^[0-9]+$' || [ "$DECOY_UID" -le 0 ]; then
    exit 0
fi

# Wait for system_server and activity manager to be ready
# (service.sh can fire before am is usable)
WAIT=0
while [ $WAIT -lt 30 ]; do
    am stack list >/dev/null 2>&1 && break
    sleep 1
    WAIT=$((WAIT + 1))
done

# Hide all user-switcher UI before switching so attacker never sees it
settings put global user_switcher_enabled 0 2>/dev/null
settings put global add_users_when_locked 0 2>/dev/null
settings put secure show_users_on_lock_screen 0 2>/dev/null
settings put secure lock_screen_show_users 0 2>/dev/null
settings put global lock_screen_show_users 0 2>/dev/null

# Remove "user" tile from Quick Settings panel
QS_TILES=$(settings get secure sysui_qs_tiles 2>/dev/null)
if echo "$QS_TILES" | grep -q "user"; then
    CLEANED=$(echo "$QS_TILES" | sed 's/,user//g; s/user,//g; s/^user$//g')
    settings put secure sysui_qs_tiles "$CLEANED" 2>/dev/null
fi

# Ensure the decoy user is started, then switch to it
am start-user "$DECOY_UID" 2>/dev/null
sleep 3
am switch-user "$DECOY_UID" 2>/dev/null

exit 0
