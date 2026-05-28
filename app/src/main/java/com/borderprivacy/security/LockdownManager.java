package com.borderprivacy.security;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.PowerManager;
import android.os.UserManager;

import com.borderprivacy.security.admin.SentinelAdminReceiver;

// Manages lockdown state: screen lock, USB kill, airplane enforcement, DPM restrictions.
public final class LockdownManager {

    static final String PREF_LOCKDOWN_ACTIVE = "lockdown_active";

    private final Context context;
    private final RadioAndUsbHardeningManager radioUsbHardeningManager;
    private final StrongAuthenticationManager strongAuthenticationManager;
    private final BootDefenseManager bootDefenseManager;
    private final AuditLog auditLog;

    public LockdownManager(Context context) {
        this.context = context.getApplicationContext();
        this.radioUsbHardeningManager = new RadioAndUsbHardeningManager(context);
        this.strongAuthenticationManager = new StrongAuthenticationManager(this.context);
        this.bootDefenseManager = new BootDefenseManager(this.context);
        this.auditLog = new AuditLog(context);
    }

    public void activate() {
        bootDefenseManager.armBfuUsbLock("lockdown mode activated");
        // Screen locks first — visually secured before root calls complete
        lockScreen();
        radioUsbHardeningManager.blockUsbDataNow("lockdown");

        // Disable airplane mode so radios stay reachable
        radioUsbHardeningManager.enforceAirplaneLockAndNetworkRadiosOff(
                "lockdown: airplane locked OFF, radios on", false, false);

        SharedPreferences prefs = context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        prefs.edit()
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, true)
                .putBoolean(AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, false)
                .putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, true)
                .putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, true)
                .putBoolean(PREF_LOCKDOWN_ACTIVE, true)
                .apply();

        radioUsbHardeningManager.restoreNetworkRadios();
        applyAdminRestrictions(true);
        auditLog.append("lockdown_activated", "lockdown on");
    }

    public void enforceHardLockdown() {
        if (RootCommandExecutor.isDryRunActive) {
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: DPM hard lockdown");
            auditLog.append("LOCKDOWN_SIMULATED", "DPM hard lockdown");
            return;
        }
        activate();
        SensorLockManager slm = new SensorLockManager(context);
        try { slm.lockMicrophone();    } catch (Exception e) { auditLog.append("hard_lock_mic_error", e.getMessage()); }
        try { slm.lockCamera();        } catch (Exception e) { auditLog.append("hard_lock_camera_error", e.getMessage()); }
        try { slm.lockMotionSensors(); } catch (Exception e) { auditLog.append("hard_lock_motion_error", e.getMessage()); }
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
            ComponentName admin = adminComponent(context);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) return;
            dpm.setUninstallBlocked(admin, context.getPackageName(), true);
        } catch (Exception ignored) {}
    }

    // Full decommission: restore USB/ADB, unblock sensors, clear DPM restrictions,
    // relinquish Device Owner, then self-uninstall. Must run off main thread.
    void decommission() {
        RootCommandExecutor.batch(context, "decommission usb restore", new String[]{
                "setprop sys.usb.config mtp,adb",
                "setprop persist.sys.usb.config mtp,adb",
                "svc usb setFunctions mtp,adb"
        });

        SensorLockManager slm = new SensorLockManager(context);
        try { slm.unlockMicrophone();    } catch (Exception ignored) {}
        try { slm.unlockCamera();        } catch (Exception ignored) {}
        try { slm.unlockMotionSensors(); } catch (Exception ignored) {}

        // clearDeviceOwnerApp() throws if any restrictions are still set — clear them first
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = adminComponent(context);
            if (dpm != null && dpm.isDeviceOwnerApp(context.getPackageName())) {
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_AIRPLANE_MODE);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_CONFIG_MOBILE_NETWORKS);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_SAFE_BOOT);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_FACTORY_RESET);

                // Reset keyguard features to default
                try {
                    dpm.setKeyguardDisabledFeatures(admin,
                            DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE);
                } catch (Exception ignored) {}

                dpm.setUninstallBlocked(admin, context.getPackageName(), false);
                dpm.clearDeviceOwnerApp(context.getPackageName());
            }
        } catch (Exception e) {
            auditLog.append("decommission_dpm_error", e.getMessage());
        }

        // Root fallback for Magisk priv-app installs
        RootCommandExecutor.run(context, "decommission self uninstall", "pm uninstall " + context.getPackageName());

        context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_LOCKDOWN_ACTIVE, false)
                .putBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false)
                .putBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, false)
                .putBoolean(AuditMonitorService.PREF_INSTANT_USB_LOCK, false)
                .apply();

        auditLog.append("decommissioned", "decommission complete");
    }

    boolean isActive() {
        return context.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                .getBoolean(PREF_LOCKDOWN_ACTIVE, false);
    }

    void returnToRealUser() {
        auditLog.append("user_switch", "switch to user 0");
        RootCommandExecutor.run(context, "return to real user", "am switch-user 0");
    }

    private void lockScreen() {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = adminComponent(context);
            if (dpm == null || !dpm.isAdminActive(admin)) {
                auditLog.append("lockdown_screen_lock_failed", "Device Policy Manager: active administrator unavailable");
                fallbackPowerKeyLock("active administrator unavailable");
                return;
            }

            // Require device credential by disabling biometric and trust-agent unlock paths.
            dpm.setKeyguardDisabledFeatures(admin,
                    DevicePolicyManager.KEYGUARD_DISABLE_BIOMETRICS
                    | DevicePolicyManager.KEYGUARD_DISABLE_TRUST_AGENTS);
            auditLog.append("lockdown_biometric_restriction", "Device Policy Manager: biometric unlock restriction applied");
            strongAuthenticationManager.requireDeviceCredentialNow();
            dpm.lockNow();
            auditLog.append("lockdown_screen_lock", "Device Policy Manager: Forced Screen Lock Executed");
            verifyDisplaySuspendedOrFallback("display remained interactive after DPM lock request");
        } catch (Exception e) {
            auditLog.append("lockdown_screen_lock_failed", "Device Policy Manager: forced screen lock failed: " + e.getMessage());
            fallbackPowerKeyLock(e.getMessage());
        }
    }

    private void verifyDisplaySuspendedOrFallback(String reason) {
        try {
            Thread.sleep(750);
            PowerManager powerManager = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            if (powerManager != null && powerManager.isInteractive()) {
                auditLog.append("lockdown_screen_lock_verification_failed", "Device Policy Manager: " + reason);
                fallbackPowerKeyLock(reason);
            } else {
                auditLog.append("lockdown_screen_lock_verified", "Device Policy Manager: display entered non-interactive state");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            auditLog.append("lockdown_screen_lock_verification_failed", "Device Policy Manager: screen-lock verification interrupted");
            fallbackPowerKeyLock("screen-lock verification interrupted");
        } catch (Exception e) {
            auditLog.append("lockdown_screen_lock_verification_failed", "Device Policy Manager: screen-lock verification failed: " + e.getMessage());
            fallbackPowerKeyLock(e.getMessage());
        }
    }

    private void applyAdminRestrictions(boolean apply) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = adminComponent(context);
            if (dpm == null || !dpm.isDeviceOwnerApp(context.getPackageName())) return;

            dpm.setUninstallBlocked(admin, context.getPackageName(), true);

            if (apply) {
                dpm.addUserRestriction(admin, UserManager.DISALLOW_AIRPLANE_MODE);
                dpm.addUserRestriction(admin, UserManager.DISALLOW_CONFIG_MOBILE_NETWORKS);
                dpm.addUserRestriction(admin, UserManager.DISALLOW_SAFE_BOOT);
                dpm.addUserRestriction(admin, UserManager.DISALLOW_FACTORY_RESET);
            } else {
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_AIRPLANE_MODE);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_CONFIG_MOBILE_NETWORKS);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_SAFE_BOOT);
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_FACTORY_RESET);
            }
            auditLog.append("dpm_restrictions", apply ? "restrictions applied" : "restrictions cleared");
        } catch (Exception e) {
            auditLog.append("dpm_restrictions_error", e.getMessage());
        }
    }

    private void fallbackPowerKeyLock(String reason) {
        RootCommandResult result = RootCommandExecutor.run(
                context,
                "Device Policy Manager forced screen lock fallback",
                "input keyevent 26");
        if (result.success) {
            auditLog.append("lockdown_screen_lock_fallback", "Root input event: power-button screen lock fallback executed after DPM failure: " + reason);
        } else {
            auditLog.append("lockdown_screen_lock_fallback_failed", "Root input event: power-button fallback failed: " + result.stderr);
        }
    }

    private static ComponentName adminComponent(Context context) {
        return new ComponentName(context, SentinelAdminReceiver.class);
    }
}
