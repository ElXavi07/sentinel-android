package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;

final class BootloaderStatusChecker {
    enum BootloaderState {
        LOCKED,
        UNLOCKED,
        TAMPERED,
        UNKNOWN
    }

    private static final String PREFS = "privacy_lock_prefs";
    private static final String KEY_CACHE = "bootloader_state_cache";
    private static final String KEY_CACHE_TIME = "bootloader_state_cache_time";
    private static final long CACHE_MS = 30_000L;

    private final Context context;
    private final RootShell rootShell = new RootShell();

    BootloaderStatusChecker(Context context) {
        this.context = context.getApplicationContext();
    }

    BootloaderState getState() {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        long now = System.currentTimeMillis();
        String cached = prefs.getString(KEY_CACHE, "");
        if (!cached.isEmpty() && now - prefs.getLong(KEY_CACHE_TIME, 0L) < CACHE_MS) {
            try {
                return BootloaderState.valueOf(cached);
            } catch (Exception ignored) {
            }
        }
        BootloaderState state = readState();
        prefs.edit()
                .putString(KEY_CACHE, state.name())
                .putLong(KEY_CACHE_TIME, now)
                .apply();
        new AuditLog(context).append("INFO", "Bootloader state: " + state.name());
        return state;
    }

    String getStateLabel() {
        switch (getState()) {
            case LOCKED:
                return "Locked";
            case UNLOCKED:
                return "Unlocked";
            case TAMPERED:
                return "Tampered";
            default:
                return "Unknown";
        }
    }

    int getStateColor() {
        switch (getState()) {
            case LOCKED:
                return 0xFF00C853;
            case UNLOCKED:
                return 0xFFFFB300;
            case TAMPERED:
                return 0xFFD32F2F;
            default:
                return 0xFFB0B0B0;
        }
    }

    boolean isSecure() {
        return getState() == BootloaderState.LOCKED;
    }

    int getScorePenalty() {
        switch (getState()) {
            case LOCKED:
                return 0;
            case UNLOCKED:
                return 15;
            case TAMPERED:
                return 25;
            default:
                return 10;
        }
    }

    private BootloaderState readState() {
        String props = rootShell.run("printf '%s\\n%s\\n' \"$(getprop ro.boot.verifiedbootstate)\" \"$(getprop ro.boot.flash.locked)\"").stdout;
        String[] lines = props.split("\\R", -1);
        String verified = lines.length > 0 ? lines[0].trim().toLowerCase(java.util.Locale.US) : "";
        if ("green".equals(verified)) {
            return BootloaderState.LOCKED;
        }
        if ("orange".equals(verified)) {
            return BootloaderState.UNLOCKED;
        }
        if ("red".equals(verified)) {
            return BootloaderState.TAMPERED;
        }
        String flashLocked = lines.length > 1 ? lines[1].trim() : "";
        if ("1".equals(flashLocked)) {
            return BootloaderState.LOCKED;
        }
        if ("0".equals(flashLocked)) {
            return BootloaderState.UNLOCKED;
        }
        return BootloaderState.UNKNOWN;
    }
}
