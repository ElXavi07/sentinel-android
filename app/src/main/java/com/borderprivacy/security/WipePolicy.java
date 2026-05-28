package com.borderprivacy.security;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;

import com.borderprivacy.security.admin.SentinelAdminReceiver;

import org.json.JSONObject;

/**
 * Configures Android's built-in failed-password wipe policy via DevicePolicyManager.
 *
 * After N consecutive wrong PIN/password attempts at the lock screen, Android
 * triggers a factory wipe automatically — no app needs to be running.
 * This works even with an unlocked bootloader because Android enforces it
 * before decryption can succeed.
 */
final class WipePolicy {
    private static final int DEFAULT_MAX_FAILURES = 10;

    private final DevicePolicyManager dpm;
    private final ComponentName       admin;

    WipePolicy(Context context) {
        dpm   = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        admin = new ComponentName(context, SentinelAdminReceiver.class);
    }

    boolean isAdminActive() {
        return dpm != null && dpm.isAdminActive(admin);
    }

    /**
     * Set max failed password attempts before wipe.
     * Pass 0 to disable (no limit).
     */
    boolean setMaxFailures(int max) {
        if (!isAdminActive()) return false;
        try {
            dpm.setMaximumFailedPasswordsForWipe(admin, max);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    int getMaxFailures() {
        if (!isAdminActive()) return 0;
        try {
            return dpm.getMaximumFailedPasswordsForWipe(admin);
        } catch (Exception e) {
            return 0;
        }
    }

    boolean setDefault() {
        return setMaxFailures(DEFAULT_MAX_FAILURES);
    }

    boolean disable() {
        return setMaxFailures(0);
    }

    JSONObject status() throws Exception {
        boolean active = isAdminActive();
        int max = active ? getMaxFailures() : 0;
        return new JSONObject()
                .put("adminActive",   active)
                .put("maxFailures",   max)
                .put("enabled",       active && max > 0)
                .put("description",   active && max > 0
                        ? "Device will wipe after " + max + " consecutive wrong lock-screen PINs."
                        : active ? "Wipe on failed attempts is disabled (limit = 0)."
                                 : "Device admin not active — enable admin first.");
    }
}
