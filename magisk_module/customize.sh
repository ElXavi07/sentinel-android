#!/system/bin/sh

ui_print "*******************************"
ui_print "  Sentinel Privacy Installer   "
ui_print "*******************************"
ui_print ""

APK="$MODPATH/system/priv-app/SentinelPrivacy/SentinelPrivacy.apk"
PERM_XML="$MODPATH/system/etc/permissions/privapp-permissions-SentinelPrivacy.xml"
PKG="com.borderprivacy.security"

# ── Verify APK is present ─────────────────────────────────────────────────────
ui_print "- Verifying APK..."
if [ ! -f "$APK" ]; then
    abort "ERROR: SentinelPrivacy.apk missing from module. Rebuild with BUILD_AND_INSTALL.bat first."
fi

# ── Verify permissions XML ────────────────────────────────────────────────────
if [ ! -f "$PERM_XML" ]; then
    abort "ERROR: privapp-permissions XML missing. Module zip is incomplete."
fi

# ── Remove existing user-installed copy ──────────────────────────────────────
# If the app was previously sideloaded, Android shadows the system copy.
# Remove it so the priv-app version takes effect after reboot.
for REQUIRED_SCRIPT in \
    "$MODPATH/udc_bfu_lockdown.sh" \
    "$MODPATH/vfs_canary_watchdog.sh" \
    "$MODPATH/core_dump_suppression.sh"; do
    if [ ! -f "$REQUIRED_SCRIPT" ]; then
        abort "ERROR: Required boot hook missing: $REQUIRED_SCRIPT"
    fi
done

ui_print "- Removing any existing user-installed copy..."
if pm list packages 2>/dev/null | grep -q "^package:${PKG}$"; then
    pm uninstall "$PKG" >/dev/null 2>&1 && \
        ui_print "  [OK] User install removed." || \
        ui_print "  [WARN] Could not remove user copy - reboot may still work."
else
    ui_print "  [OK] No user install found."
fi

# ── Set file permissions ──────────────────────────────────────────────────────
ui_print "- Setting file permissions..."
set_perm_recursive "$MODPATH/system/priv-app/SentinelPrivacy" root root 0755 0644
set_perm_recursive "$MODPATH/system/etc/permissions"          root root 0755 0644
set_perm "$MODPATH/post-fs-data.sh"                           root root 0755
set_perm "$MODPATH/service.sh"                                root root 0755
set_perm "$MODPATH/udc_bfu_lockdown.sh"                       root root 0755
set_perm "$MODPATH/vfs_canary_watchdog.sh"                    root root 0755
set_perm "$MODPATH/core_dump_suppression.sh"                  root root 0755
if [ -f "$MODPATH/bin/busybox" ]; then
    set_perm "$MODPATH/bin/busybox"                           root root 0755
fi

# Direct early-boot persistence: duplicate critical boot hooks outside the
# module path so they still execute when Magisk enters core-only mode.
ui_print "- Installing direct boot security hooks..."
mkdir -p /data/adb/post-fs-data.d /data/adb/service.d /data/adb/sentinel/bin

install_boot_hook() {
    SRC="$1"
    NAME="$2"
    cp -f "$SRC" "/data/adb/post-fs-data.d/$NAME"
    cp -f "$SRC" "/data/adb/service.d/$NAME"
    chown 0:0 "/data/adb/post-fs-data.d/$NAME" "/data/adb/service.d/$NAME" 2>/dev/null
    chmod 0755 "/data/adb/post-fs-data.d/$NAME" "/data/adb/service.d/$NAME"
}

install_boot_hook "$MODPATH/udc_bfu_lockdown.sh" "sentinel_udc_bfu_lockdown.sh"
install_boot_hook "$MODPATH/vfs_canary_watchdog.sh" "sentinel_vfs_canary_watchdog.sh"
install_boot_hook "$MODPATH/core_dump_suppression.sh" "sentinel_core_dump_suppression.sh"

if [ -f "$MODPATH/bin/busybox" ]; then
    cp -f "$MODPATH/bin/busybox" /data/adb/sentinel/bin/busybox
    chown 0:0 /data/adb/sentinel/bin/busybox 2>/dev/null
    chmod 0755 /data/adb/sentinel/bin/busybox
    ui_print "  [OK] Bundled busybox deployed for inotifyd."
else
    ui_print "  [WARN] Bundled busybox missing; VFS canary will attempt toybox inotifyd fallback."
fi

# ── Record APK hash for tamper detection ─────────────────────────────────────
ui_print "- Recording APK integrity hash..."
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$APK" | awk '{print $1}' > "$MODPATH/apk_sha256.txt"
elif command -v toybox >/dev/null 2>&1; then
    toybox sha256sum "$APK" | awk '{print $1}' > "$MODPATH/apk_sha256.txt"
fi

ui_print ""
ui_print "- Sentinel Privacy installed as a privileged system app."
ui_print "- Reboot to activate. Cannot be uninstalled by users."
ui_print ""
