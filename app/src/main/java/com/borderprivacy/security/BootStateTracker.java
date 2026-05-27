package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.app.KeyguardManager;
import android.os.SystemClock;

public final class BootStateTracker {
    enum DeviceUnlockState {
        BFU,
        AFU
    }

    static final String PREFS = "boot_state_tracker";
    private static final String LAST_BOOT_TIME_MS = "last_boot_time_ms";
    private static final String UNLOCKED_SINCE_BOOT = "unlocked_since_boot";

    private final SharedPreferences prefs;

    BootStateTracker(Context context) {
        Context app = context.getApplicationContext();
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.N) {
            app = app.createDeviceProtectedStorageContext();
        }
        prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (!prefs.contains(LAST_BOOT_TIME_MS)) {
            prefs.edit().putLong(LAST_BOOT_TIME_MS, estimatedBootWallTime()).apply();
        }
        KeyguardManager keyguardManager = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        if (keyguardManager != null && !keyguardManager.isDeviceLocked()) {
            recordUserPresent();
        }
    }

    void recordBoot() {
        prefs.edit()
                .putLong(LAST_BOOT_TIME_MS, System.currentTimeMillis())
                .putBoolean(UNLOCKED_SINCE_BOOT, false)
                .apply();
    }

    void recordUserPresent() {
        prefs.edit().putBoolean(UNLOCKED_SINCE_BOOT, true).apply();
    }

    long getTimeSinceBoot() {
        return Math.max(0L, System.currentTimeMillis() - prefs.getLong(LAST_BOOT_TIME_MS, estimatedBootWallTime()));
    }

    boolean hasBeenUnlockedSinceBoot() {
        return prefs.getBoolean(UNLOCKED_SINCE_BOOT, false);
    }

    DeviceUnlockState getCurrentState() {
        return hasBeenUnlockedSinceBoot() ? DeviceUnlockState.AFU : DeviceUnlockState.BFU;
    }

    String getFormattedUptime() {
        long seconds = getTimeSinceBoot() / 1000L;
        long days = seconds / 86400L;
        long hours = (seconds % 86400L) / 3600L;
        long minutes = (seconds % 3600L) / 60L;
        if (days > 0) {
            return days + "d " + hours + "h";
        }
        if (hours > 0) {
            return hours + "h " + minutes + "m";
        }
        return minutes + "m";
    }

    private long estimatedBootWallTime() {
        return System.currentTimeMillis() - SystemClock.elapsedRealtime();
    }

    public static final class Receiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            BootStateTracker tracker = new BootStateTracker(context);
            String action = intent.getAction();
            if (Intent.ACTION_BOOT_COMPLETED.equals(action) || Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)) {
                tracker.recordBoot();
            } else if (Intent.ACTION_USER_PRESENT.equals(action)) {
                tracker.recordUserPresent();
            }
        }
    }
}
