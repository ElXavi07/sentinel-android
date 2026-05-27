package com.borderprivacy.security;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.UserManager;

// Manages lockdown state: screen lock, USB kill, airplane enforcement, DPM restrictions.
final class LockdownManager {

    static final String PREF_LOCKDOWN_ACTIVE = "lockdown_active";

    private final Context context;
    private final DeviceStateManager stateManager;
    private final AuditLog auditLog;

    LockdownManager(Context context) {
        this.context = context.getApplicationContext();
        this.stateManager = new DeviceStateManager(context);
        this.auditLog = new AuditLog(context);
    }

    void activate() {
        // Screen locks first — visually secured before root calls complete
        lockScreen();
        stateManager.blockUsbDataNow("lockdown");

        // Disable airplane mode so radios stay reachable
        new RootShell().batch(new String[]{
                "settings put global airplane_mode_on 0",
                "cmd connectivity airplane-mode disable",
                "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false"
        });
        stateManager.enforceAirplaneLockAndNetworkRadiosOff(
                "lockdown: airplane locked OFF, radios on", false, false);

        SharedPreferences prefs = context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        prefs.edit()
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, true)
                .putBoolean(AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, false)
                .putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, true)
                .putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true)
                .putBoolean(PREF_LOCKDOWN_ACTIVE, true)
                .apply();

        stateManager.restoreNetworkRadios();
        applyAdminRestrictions(true);
        auditLog.append("lockdown_activated", "lockdown on");
    }

    void deactivate() {
        SharedPreferences prefs = context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        prefs.edit()
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false)
                .putBoolean(PREF_LOCKDOWN_ACTIVE, false)
                .apply();

        applyAdminRestrictions(false);
        auditLog.append("lockdown_deactivated", "lockdown off");
    }

    // Blocks uninstall via DPM; called on startup. No-op if not Device Owner.
    static void enforceImmortal(Context context) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = new ComponentName(context, BorderDeviceAdminReceiver.class);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) return;
            dpm.setUninstallBlocked(admin, context.getPackageName(), true);
        } catch (Exception ignored) {}
    }

    // Full decommission: restore USB/ADB, unblock sensors, clear DPM restrictions,
    // relinquish Device Owner, then self-uninstall. Must run off main thread.
    void decommission() {
        new RootShell().batch(new String[]{
                "setprop sys.usb.config mtp,adb",
                "setprop persist.sys.usb.config mtp,adb",
                "svc usb setFunctions mtp,adb"
        });

        SensorLockManager slm = new SensorLockManage