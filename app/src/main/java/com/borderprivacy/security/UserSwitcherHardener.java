package com.borderprivacy.security;

import android.content.Context;

import org.json.JSONObject;

/**
 * Hides all traces of multiple-user mode from the Android UI.
 *
 * When the decoy user is active, an attacker should see a single-user
 * phone with no affordance to switch profiles. This class disables:
 *  - The user switcher toggle in Android Settings
 *  - The "user" tile in the Quick Settings panel
 *  - The user avatar / switcher on the lock screen
 *  - The multi-user entry in Settings > System
 *
 * hide() is called right before switching to the decoy user.
 * restore() is called when switching back to the real user (owner).
 *
 * Root is required. All changes survive across QS panel re-opens because
 * they modify the Settings database, not just in-memory state.
 */
final class UserSwitcherHardener {

    private final AuditLog  auditLog;
    private final Context   context;

    UserSwitcherHardener(Context context) {
        this.context = context.getApplicationContext();
        auditLog     = new AuditLog(this.context);
    }

    /**
     * Hides the user switcher. Call this just before am switch-user.
     */
    JSONObject hide() throws Exception {
        // 1. Kill the global user switcher UI toggle.
        //    This removes the user switcher from Quick Settings and
        //    the lock screen on AOSP / Pixel / most ROMs.
        RootCommandExecutor.run(context, "hide user switcher", "settings put global user_switcher_enabled 0");

        // 2. Remove the "user" tile from the active Quick Settings panel
        //    so it doesn't show up even if the toggle above is ignored.
        removeUserQsTile();

        // 3. Lock screen: hide the user avatar/switcher shown above the clock.
        //    Key varies by Android version — try all known variants.
        RootCommandExecutor.batch(context, "hide lock screen users", new String[]{
                "settings put secure show_users_on_lock_screen 0",
                "settings put secure lock_screen_show_users 0",
                "settings put global lock_screen_show_users 0"
        });

        // 4. Disable the "Add user from lock screen" option so no one
        //    can create a new user while on the decoy profile.
        RootCommandExecutor.run(context, "disable locked user creation", "settings put global add_users_when_locked 0");

        // 5. In the decoy user's context, also set user_switcher_enabled = 0
        //    so if someone digs into Settings > System they find nothing.
        //    We run this after the switch via BootReceiver-style boot, but
        //    also attempt it now for the current user context.
        RootCommandExecutor.run(context, "hide current user switcher", "settings put --user current global user_switcher_enabled 0");

        auditLog.append("USER_SWITCHER_HIDDEN", "User switcher UI disabled for decoy mode");

        return new JSONObject()
                .put("status", "hidden")
                .put("actions", "user_switcher_enabled=0, qs_user_tile_removed, lock_screen_user_hidden, add_users_when_locked=0");
    }

    /**
     * Restores the user switcher. Call this after switching back to owner (user 0).
     * Only run this from the REAL user — never from the decoy.
     */
    JSONObject restore() throws Exception {
        RootCommandExecutor.batch(context, "restore user switcher", new String[]{
                "settings put global user_switcher_enabled 1",
                "settings put secure show_users_on_lock_screen 1",
                "settings put secure lock_screen_show_users 1",
                "settings put global lock_screen_show_users 1",
                "settings put global add_users_when_locked 1"
        });

        // Clear reboot-persistence flag — owner is back on the real user
        // so the next reboot should NOT auto-switch to decoy.
        try { new DuressPinManager(context).clearDuressActive(); } catch (Exception ignored) {}

        // Re-add the user tile to QS if it was there before (optional — many
        // users won't miss it; skip to avoid drawing attention)
        // restoreUserQsTile();

        auditLog.append("USER_SWITCHER_RESTORED", "User switcher UI restored after returning to real user");

        return new JSONObject()
                .put("status", "restored")
                .put("note", "User switcher UI re-enabled for real user");
    }

    // ── QS tile manipulation ──────────────────────────────────────────────────

    /**
     * Remove the "user" tile from the active QS panel for the current user.
     * The QS tile list is stored as a comma-separated string in Settings.Secure.
     */
    private void removeUserQsTile() {
        try {
            String tiles = RootCommandExecutor.run(context, "read QS tiles", "settings get secure sysui_qs_tiles").stdout.trim();
            if (tiles.isEmpty() || "null".equals(tiles)) return;

            // Remove every variant Android uses for the user tile
            String cleaned = tiles
                    .replaceAll(",?\\buser\\b,?", ",")  // "user" surrounded by commas
                    .replaceAll("^,|,$", "")             // leading/trailing comma
                    .replaceAll(",,+", ",");             // double commas

            if (!cleaned.equals(tiles)) {
                RootCommandExecutor.run(context, "write QS tiles", "settings put secure sysui_qs_tiles \"" + cleaned + "\"");
                auditLog.append("QS_USER_TILE_REMOVED", "Removed user tile from QS panel");
            }
        } catch (Exception e) {
            auditLog.append("QS_USER_TILE_ERR", "Could not remove user QS tile: " + e.getMessage());
        }
    }

    /** Check current state. */
    JSONObject status() throws Exception {
        String switcherEnabled = RootCommandExecutor.run(context, "status user switcher", "settings get global user_switcher_enabled").stdout.trim();
        String lockScreenUsers = RootCommandExecutor.run(context, "status lock screen users", "settings get secure show_users_on_lock_screen").stdout.trim();
        String qsTiles         = RootCommandExecutor.run(context, "status QS tiles", "settings get secure sysui_qs_tiles").stdout.trim();
        boolean userTileInQs   = qsTiles.contains("user");

        boolean hidden = "0".equals(switcherEnabled) && !userTileInQs;
        return new JSONObject()
                .put("hidden",              hidden)
                .put("userSwitcherEnabled", switcherEnabled)
                .put("lockScreenUsers",     lockScreenUsers)
                .put("userTileInQs",        userTileInQs);
    }
}
