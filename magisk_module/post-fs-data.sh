#!/system/bin/sh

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

APK="$MODDIR/system/priv-app/SentinelPrivacy/SentinelPrivacy.apk"
HASH_FILE="$MODDIR/apk_sha256.txt"
TAMPER_LOG="/data/adb/modules/PrivacyLock/tamper.log"

[ -f "$APK" ] || exit 0
[ -f "$HASH_FILE" ] || exit 0

EXPECTED=$(cat "$HASH_FILE" 2>/dev/null)
if command -v sha256sum >/dev/null 2>&1; then
  FOUND=$(sha256sum "$APK" | awk '{print $1}')
else
  FOUND=$(toybox sha256sum "$APK" | awk '{print $1}')
fi

if [ "$EXPECTED" != "$FOUND" ]; then
  {
    date
    echo "Sentinel Privacy APK tamper detected"
    echo "expected=$EXPECTED"
    echo "found=$FOUND"
    echo "---"
  } >> "$TAMPER_LOG"
fi

exit 0
