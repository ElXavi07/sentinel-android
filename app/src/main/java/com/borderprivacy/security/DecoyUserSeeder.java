package com.borderprivacy.security;

import android.content.Context;

/**
 * Seeds a newly created decoy user with realistic-looking content
 * so it appears to be a real secondary profile with initialized local state.
 *
 * Runs once after pm create-user. All commands execute in the context of
 * the target user via --user <id> or am command routing.
 *
 * What gets added:
 *  - A small set of convincing fake contacts (name + mobile number)
 *  - Basic display/audio settings so the profile looks used
 *  - System wallpaper assignment
 *  - A couple of fake calendar events (if calendar provider is available)
 *
 * This is best-effort — any individual step that fails is silently skipped.
 */
final class DecoyUserSeeder {

    private final AuditLog  auditLog;
    private final Context   context;

    DecoyUserSeeder(Context context) {
        this.context = context.getApplicationContext();
        auditLog = new AuditLog(this.context);
    }

    /** Run all seeding steps for the given decoy user ID. */
    void seed(int userId) {
        seed(userId, true, true, true);
    }

    /** Run selected seeding steps for the given decoy user ID. */
    void seed(int userId, boolean dummySms, boolean fakeContacts, boolean browserHistory) {
        auditLog.append("DECOY_SEED_START", "Seeding decoy user " + userId);
        if (dummySms) insertDummySms(userId);
        if (fakeContacts) insertFakeContacts(userId);
        applyUsedLookSettings(userId);
        setWallpaper(userId);
        if (browserHistory) fakeCalendarEvents(userId);
        auditLog.append("DECOY_SEED_DONE", "Decoy user " + userId + " seeding complete");
    }

    // ── Contacts ─────────────────────────────────────────────────────────────

    private static final String[][] CONTACTS = {
        {"Mom",           "(555) 204-1823"},
        {"Alex Rivera",   "(555) 318-7492"},
        {"Sarah K.",      "(555) 467-2091"},
        {"Work",          "(555) 800-4400"},
        {"Dr. Patel",     "(555) 922-3311"},
        {"Jake",          "(555) 139-5508"},
    };

    private void insertFakeContacts(int userId) {
        for (String[] c : CONTACTS) {
            try {
                // 1. Create the raw_contact row
                RootCommandResult r = run(
                    "content insert --user " + userId
                    + " --uri content://com.android.contacts/raw_contacts"
                    + " --bind account_type:s:'' --bind account_name:s:''");
                long rawId = parseInsertId(r.stdout);
                if (rawId < 0) continue;

                // 2. Add structured name
                run(
                    "content insert --user " + userId
                    + " --uri content://com.android.contacts/data"
                    + " --bind raw_contact_id:i:" + rawId
                    + " --bind mimetype:s:'vnd.android.cursor.item/name'"
                    + " --bind data1:s:'" + c[0] + "'");

                // 3. Add mobile phone (data2=2 = TYPE_MOBILE)
                run(
                    "content insert --user " + userId
                    + " --uri content://com.android.contacts/data"
                    + " --bind raw_contact_id:i:" + rawId
                    + " --bind mimetype:s:'vnd.android.cursor.item/phone_v2'"
                    + " --bind data1:s:'" + c[1] + "'"
                    + " --bind data2:i:2");

            } catch (Exception ignored) {}
        }
    }

    private void insertDummySms(int userId) {
        String[][] messages = {
                {"Mom", "Landed. I will call you later."},
                {"Alex Rivera", "Coffee tomorrow still works."},
                {"Work", "Got it, thanks."}
        };
        long now = System.currentTimeMillis();
        for (int i = 0; i < messages.length; i++) {
            String address = messages[i][0].replace("'", "'\\''");
            String body = messages[i][1].replace("'", "'\\''");
            long date = now - ((long) (i + 1) * 43_200_000L);
            try {
                run(
                    "content insert --user " + userId
                    + " --uri content://sms/inbox"
                    + " --bind address:s:'" + address + "'"
                    + " --bind body:s:'" + body + "'"
                    + " --bind date:l:" + date
                    + " --bind read:i:1");
            } catch (Exception ignored) {}
        }
    }

    // ── Settings that make a profile look "used" ──────────────────────────────

    private void applyUsedLookSettings(int userId) {
        RootCommandExecutor.batch(context, "decoy user appearance settings", new String[]{
            // Screen brightness — auto, mid-range
            "settings put --user " + userId + " system screen_brightness 180",
            "settings put --user " + userId + " system screen_brightness_mode 1",
            // Volume levels look normal
            "settings put --user " + userId + " system volume_music 8",
            "settings put --user " + userId + " system volume_ring 5",
            "settings put --user " + userId + " system volume_notification 5",
            // Normal font scale
            "settings put --user " + userId + " system font_scale 1.0",
            // Show notifications on lock screen
            "settings put --user " + userId + " secure lock_screen_show_notifications 1",
            "settings put --user " + userId + " secure lock_screen_allow_private_notifications 0",
            // 24h clock (common setting people change)
            "settings put --user " + userId + " system time_12_24 24",
            // Haptic feedback on
            "settings put --user " + userId + " system haptic_feedback_enabled 1",
            // Show battery percentage
            "settings put --user " + userId + " system show_battery_percent 1",
        });
    }

    // ── Wallpaper ─────────────────────────────────────────────────────────────

    private void setWallpaper(int userId) {
        // Try system wallpaper locations in order
        String[] candidates = {
            "/system/media/wallpaper.png",
            "/system/media/wallpaper.jpg",
            "/product/media/wallpaper.png",
            "/product/media/wallpaper.jpg",
        };
        for (String path : candidates) {
            RootCommandResult r = run("test -f '" + path + "' && echo yes");
            if ("yes".equals(r.stdout.trim())) {
                run("cmd wallpaper set --user " + userId + " '" + path + "' 2>/dev/null || true");
                break;
            }
        }
    }

    // ── Calendar events ───────────────────────────────────────────────────────

    private void fakeCalendarEvents(int userId) {
        // Create a local calendar for the decoy user first
        try {
            RootCommandResult calResult = run(
                "content insert --user " + userId
                + " --uri content://com.android.calendar/calendars"
                + " --bind account_name:s:'local'"
                + " --bind account_type:s:'LOCAL'"
                + " --bind name:s:'My Calendar'"
                + " --bind ownerAccount:s:'local'"
                + " --bind visible:i:1"
                + " --bind syncEvents:i:1");
            long calId = parseInsertId(calResult.stdout);
            if (calId < 0) return;

            // Timestamps: events in the past few weeks so they look real
            long now = System.currentTimeMillis();
            long day = 86_400_000L;

            insertEvent(userId, calId, "Dentist appointment",   now - 3 * day,  now - 3 * day  + 3_600_000);
            insertEvent(userId, calId, "Lunch with Alex",       now - 7 * day,  now - 7 * day  + 3_600_000);
            insertEvent(userId, calId, "Team meeting",          now + 2 * day,  now + 2 * day  + 5_400_000);
        } catch (Exception ignored) {}
    }

    private void insertEvent(int userId, long calId, String title, long start, long end) {
        // dtstart/dtend are stored in MILLISECONDS (not seconds) per CalendarContract spec.
        // Use :l: (long) binding to avoid integer overflow past 2038.
        run(
            "content insert --user " + userId
            + " --uri content://com.android.calendar/events"
            + " --bind calendar_id:l:" + calId
            + " --bind title:s:'" + title + "'"
            + " --bind dtstart:l:" + start
            + " --bind dtend:l:"   + end
            + " --bind eventTimezone:s:'America/New_York'"
            + " --bind hasAlarm:i:0");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * Parse the new row ID from a {@code content insert} result.
     * Modern Android returns: {@code Result: uri=content://com.android.contacts/raw_contacts/5}
     * Legacy Android returns: {@code Result: id=5}
     * Returns -1 on failure.
     */
    private long parseInsertId(String output) {
        if (output == null) return -1;
        try {
            // Modern format: "Result: uri=content://.../5"
            if (output.contains("uri=")) {
                String uri = output.trim().split("uri=")[1].trim().split("\\s+")[0];
                int slash = uri.lastIndexOf('/');
                if (slash >= 0) return Long.parseLong(uri.substring(slash + 1));
            }
            // Legacy format: "Result: id=5"
            if (output.contains("id=")) {
                String after = output.trim().split("id=")[1].trim();
                return Long.parseLong(after.split("[^0-9]")[0]);
            }
        } catch (Exception ignored) {}
        return -1;
    }

    private RootCommandResult run(String command) {
        return RootCommandExecutor.run(context, "decoy user seeder", command);
    }
}
