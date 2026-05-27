package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;

import org.json.JSONArray;

public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        Context app = context.getApplicationContext();
        // BroadcastReceiver.onReceive runs on the main thread with a 10-second ANR budget.
        // All root shell / heavy work must run off-thread. We use goAsync() to extend
        // the timeout, then do everything in a background thread.
        final PendingResult pendingResult = goAsync();
        new Thread(() -> {
            try {
                doBootWork(app);
            } finally {
                pendingResult.finish();
            }
        }).start();
    }

    private void doBootWork(Context app) {
        new BootStateTracker(app).recordBoot();
        AuditLog auditLog = new AuditLog(app);
        SharedPreferences prefs = app.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        RootShell root = new RootShell();
        if (prefs.getBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, false)) {
            root.batch(new String[]{"svc usb setFunctions none", "settings put global adb_enabled 0"});
        }
        if (prefs.getBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false)
                || prefs.getBoolean(AuditMonitorService.PREF_FORCE_NETWORK_RADIOS_OFF, false)) {
            boolean airplaneModeOn = prefs.getBoolean(AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, false);
            java.util.List<String> commands = new java.util.ArrayList<>();
            commands.add("settings put global airplane_mode_on " + (airplaneModeOn ? "1" : "0"));
            commands.add("cmd connectivity airplane-mode " + (airplaneModeOn ? "enable" : "disable"));
            commands.add("am broadcast -a android.intent.action.AIRPLANE_MODE --ez state " + (airplaneModeOn ? "true" : "false"));
            if (prefs.getBoolean(AuditMonitorService.PREF_FORCE_NETWORK_RADIOS_OFF, false)) {
                commands.add("svc wifi disable");
                commands.add("cmd wifi set-wifi-enabled disabled");
                commands.add("svc data disable");
                commands.add("cmd phone data disable");
            }
            root.batch(commands.toArray(new String[0]));
        }
        if (prefs.getBoolean(SensorLockManager.PREF_MIC, false)) {
            try {
                new SensorLockManager(app).lockMicrophone();
            } catch (Exception ignored) {
                root.run("settings put global microphone_mute_state 1");
            }
        }
        if (prefs.getBoolean(SensorLockManager.PREF_CAMERA, false)) {
            try {
                new SensorLockManager(app).lockCamera();
            } catch (Exception ignored) {
                root.run("settings put global camera_disabled 1");
            }
        }
        if (prefs.getBoolean(SensorLockManager.PREF_MOTION, false)) {
            try {
                new SensorLockManager(app).lockMotionSensors();
            } catch (Exception ignored) {
            }
        }
        if (prefs.getBoolean(PrivacyLocationManager.PREF_LOCATION_KILLED, false)) {
            try {
                JSONArray revoked = new JSONArray(prefs.getString(PrivacyLocationManager.PREF_REVOKED, "[]"));
                java.util.List<String> commands = new java.util.ArrayList<>();
                for (int i = 0; i < revoked.length(); i++) {
                    String pkg = revoked.optString(i);
                    commands.add("appops set '" + pkg.replace("'", "'\\''") + "' ACCESS_FINE_LOCATION deny");
                    commands.add("appops set '" + pkg.replace("'", "'\\''") + "' ACCESS_COARSE_LOCATION deny");
                }
                commands.add("settings put secure location_mode 0");
                root.batch(commands.toArray(new String[0]));
            } catch (Exception ignored) {
            }
        }
        if (prefs.getBoolean("audit_monitor_running", false)) {
            Intent service = new Intent(app, AuditMonitorService.class);
            if (Build.VERSION.SDK_INT >= 26) {
                app.startForegroundService(service);
            } else {
                app.startService(service);
            }
        }
        // Restore lockdown state: re-lock airplane mode OFF, keep radios ON, restart USB block
        if (prefs.getBoolean(LockdownManager.PREF_LOCKDOWN_ACTIVE, false)) {
            // Ensure WiFi + data are on (airplane mode locked OFF)
            root.batch(new String[]{
                    "settings put global airplane_mode_on 0",
                    "cmd connectivity airplane-mode disable",
                    "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false",
                    "svc wifi enable",
                    "cmd wifi set-wifi-enabled enabled",
                    "svc data enable",
                    "cmd phone data enable",
                    "svc usb setFunctions none"
            });
            auditLog.append("LOCKDOWN_RESTORE", "Lockdown was active before reboot — airplane lock and USB kill restored");
        }
        // Restart volume button duress service if it was enabled
        if (prefs.getBoolean(VolumeButtonDuressService.PREF_VOLUME_DURESS_ENABLED, false)) {
            Intent volService = new Intent(app, VolumeButtonDuressService.class);
            if (Build.VERSION.SDK_INT >= 26) {
                app.startForegroundService(volService);
            } else {
                app.startService(volService);
            }
        }
        prefs.edit().putBoolean("boot_restore_banner_pending", true).apply();
        auditLog.append("BOOT_RESTORE", "Settings restored after reboot");

        // ── Boot mode check: detect recovery or fastboot access ──────────────
        new Thread(() -> {
            try {
                BootModeChecker.BootMode mode = new BootModeChecker().detect();
                if (mode == BootModeChecker.BootMode.RECOVERY
                        || mode == BootModeChecker.BootMode.FASTBOOT) {
                    auditLog.append("SECURITY_CRITICAL",
                            "Device booted from " + mode.name() + " — potential unauthorized access. Applying max lockdown.");
                    // Max lockdown: destroy keys, wipe ADB keys, lock everything
                    new KeyDestroyer().destroyAll();
                    try { new DeveloperOptionsHardener(app).harden(); } catch (Exception ignored) {}
                    root.batch(new String[]{
                            "settings put global adb_enabled 0",
                            "svc usb setFunctions none",
                            "setprop persist.sys.usb.config none"
                    });
                    UnexpectedRebootNotification.show(app, -1); // -1 = recovery alert
                } else {
                    auditLog.append("BOOT_MODE", "Boot mode: " + mode.name());
                }
            } catch (Exception e) {
                auditLog.append("BOOT_MODE_ERR", e.getMessage());
            }
        }).start();

        // ── Unexpected reboot detection ───────────────────────────────────────
        RebootGuard rebootGuard = new RebootGuard(app);
        if (rebootGuard.wasUnexpected()) {
            auditLog.append("SECURITY", "Unexpected reboot detected - lockdown applied");
            // Full hardening including ADB keys and developer options
            try { new DeveloperOptionsHardener(app).harden(); } catch (Exception ignored) {}
            root.batch(new String[]{
                    "settings put global adb_enabled 0",
                    "svc usb setFunctions none",
                    "am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS",
                    "setprop persist.sys.usb.config none"
            });
            rebootGuard.recordUnexpectedAndClear();
            UnexpectedRebootNotification.show(app, rebootGuard.getUnexpectedRebootCount());
        } else {
            rebootGuard.clearExpectedFlag();
        }

        // ── Duress reboot persistence ─────────────────────────────────────────
        // If duress was active before this reboot (attacker switched off or phone
        // died), automatically switch back to the decoy user so the attacker
        // never lands on the real user profile.
        DuressPinManager duressManager = new DuressPinManager(app);
        if (duressManager.isDuressActive()) {
            int decoyUserId = app.getSharedPreferences("duress_pin_gate", Context.MODE_PRIVATE)
                    .getInt("decoy_user_id", -1);
            if (decoyUserId > 0) {
                auditLog.append("DURESS_REBOOT",
                        "Duress was active before reboot — auto-switching to decoy user " + decoyUserId);
                final int uid = decoyUserId;
                new Thread(() -> {
                    // Wait for system to be fully up so am switch-user works
                    try { Thread.sleep(7000); } catch (InterruptedException ignored) {}
                    // Re-hide the switcher (settings reset on reboot)
                    try { new UserSwitcherHardener(app).hide(); } catch (Exception ignored) {}
                    root.run("am start-user " + uid);
                    try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
                    root.run("am switch-user " + uid);
                }).start();
            }
        }
    }
}
                                                                                                                                                                                                                                                                                                                        