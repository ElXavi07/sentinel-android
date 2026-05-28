package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;

final class RebootGuard {
    private static final String PREFS = "privacy_lock_prefs";
    private static final String KEY_EXPECTED = "shutdown_was_expected";
    private static final String KEY_INITIALIZED = "reboot_guard_initialized";
    private static final String KEY_REBOOT_TIME = "last_reboot_timestamp";
    private static final String KEY_UNEXPECTED_COUNT = "unexpected_reboot_count";

    private final SharedPreferences prefs;

    RebootGuard(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    void markIntentional() {
        prefs.edit()
                .putBoolean(KEY_EXPECTED, true)
                .putBoolean(KEY_INITIALIZED, true)
                .putLong(KEY_REBOOT_TIME, System.currentTimeMillis())
                .apply();
    }

    boolean isIntentionalShutdownPending() {
        prefs.edit().putBoolean(KEY_INITIALIZED, true).apply();
        return prefs.getBoolean(KEY_EXPECTED, false);
    }

    boolean wasUnexpected() {
        if (!prefs.getBoolean(KEY_INITIALIZED, false)) {
            prefs.edit()
                    .putBoolean(KEY_INITIALIZED, true)
                    .putBoolean(KEY_EXPECTED, false)
                    .apply();
            return false;
        }
        return !prefs.getBoolean(KEY_EXPECTED, false);
    }

    void recordUnexpectedAndClear() {
        int count = prefs.getInt(KEY_UNEXPECTED_COUNT, 0);
        prefs.edit()
                // Mark as "handled" so the NEXT boot is not also flagged as unexpected.
                // clearExpectedFlag() will reset this to false on the next normal boot.
                .putBoolean(KEY_EXPECTED, true)
                .putInt(KEY_UNEXPECTED_COUNT, count + 1)
                .apply();
    }

    void clearExpectedFlag() {
        // After a normal boot completes, reset so the next reboot is flagged if
        // markIntentional() is not called before shutdown.
        prefs.edit().putBoolean(KEY_EXPECTED, false).apply();
    }

    int getUnexpectedRebootCount() {
        return prefs.getInt(KEY_UNEXPECTED_COUNT, 0);
    }

    void resetCount() {
        prefs.edit().putInt(KEY_UNEXPECTED_COUNT, 0).apply();
    }
}
