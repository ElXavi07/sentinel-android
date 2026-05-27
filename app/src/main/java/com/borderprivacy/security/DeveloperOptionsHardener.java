package com.borderprivacy.security;

import android.content.Context;

import org.json.JSONObject;

/**
 * Closes the Developer Options attack surface.
 *
 * ADB can be re-enabled from Developer Options even after the app disables it.
 * This class kills Developer Options entirely and wipes ADB authorization keys
 * so even a previously-trusted computer cannot connect.
 *
 * Called during:
 *  - All panic profile executions
 *  - EmergencyPowerOff sequence
 *  - Screen-off in Travel mode
 *  - ShutdownReceiver (unexpected shutdown)
 *  - BootReceiver (on every boot)
 */
final class DeveloperOptionsHardener {

    private final RootShell root = new RootShell();
    private final AuditLog  auditLog;

    DeveloperOptionsHardener(Context context) {
        auditLog = new AuditLog(context);
    }

    /**
     * Full hardening:
     *  1. Disable ADB
     *  2. Disable Developer Options (hides the menu in Settings)
     *  3. Wipe authorized ADB keys (prevents trusted-computer reconnect)
     *  4. Lock USB to charge-only, persisted across reboots
     */
    JSONObject harden() throws Exception {
        RootShell.Result result = root.batch(new String[]{
                // Disable ADB over USB
                "settings put global adb_enabled 0",
                // Hide Developer Options entirely
                "settings put global development_settings_enabled 0",
                // Wipe all authorized ADB host keys
                "echo '' > /data/misc/adb/adb_keys",
                "chmod 600 /data/misc/adb/adb_keys",
                // Lock USB to charge-only, survive reboot
                "svc usb setFunctions none",
                "setprop sys.usb.config none",
                "setprop persist.sys.usb.config none",
                // Disable ADB over WiFi (TCP)
                "setprop service.adb.tcp.port -1",
                "stop adbd"
        });
        auditLog.append("DEV_OPTIONS_HARDENED",
                "Developer options disabled, ADB keys wiped, USB locked to charge-only");
        return new JSONObject()
                .put("ok",     result.ok())
                .put("stdout", result.stdout)
                .put("stderr", result.stderr)
                .put("actions", "adb_disabled, dev_options_hidden, adb_keys_wiped, usb_charge_only, adb_tcp_disabled");
    }

    /**
     * Wipe only the ADB keys — fast, minimal surface, use during screen-off
     * travel mode where full harden would be disruptive.
     */
    boolean wipeAdbKeys() {
        RootShell.Result r = root.batch(new String[]{
                "echo '' > /data/misc/adb/adb_keys",
                "chmod 600 /data/misc/adb/adb_keys"
        });
        if (r.ok()) {
            auditLog.append("ADB_KEYS_WIPED", "ADB authorization keys wiped");
        }
        return r.ok();
    }

    /** Check current state. */
    JSONObject status() throws Exception {
        String adb      = root.run("settings get global adb_enabled").stdout.trim();
        String devOpts  = root.run("settings get global development_settings_enabled").stdout.trim();
        String usbConf  = root.run("getprop persist.sys.usb.config").stdout.trim();
        String adbKeys  = root.run("cat /data/misc/adb/adb_keys 2>/dev/null | wc -c").stdout.trim();
        int keyBytes    = 0;
        try { keyBytes  = Integer.parseInt(adbKeys.trim()); } catch (Exception ignored) {}
        return new JSONObject()
                .put("adbEnabled",      "1".equals(adb))
                .put("devOptionsOn",    "1".equals(devOpts))
                .put("usbConfig",       usbConf)
                .put("adbKeyBytes",     keyBytes)
                .put("adbKeysPresent",  keyBytes > 2)
                .put("hardened",        !"1".equals(adb) && !"1".equals(devOpts));
    }
}
