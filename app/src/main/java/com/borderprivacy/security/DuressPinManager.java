package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import org.json.JSONObject;

import java.io.File;
import java.io.FileWriter;
import java.util.Arrays;
import java.security.SecureRandom;
import java.security.spec.KeySpec;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Manages the duress (decoy) PIN.
 *
 * When a user enters the duress PIN at the app unlock screen, the app appears
 * to behave normally but switches Android to an isolated decoy user profile,
 * hiding all real data. The attacker sees an empty phone.
 *
 * Storage: the duress PIN is hashed with PBKDF2-SHA256 (same KDF as real
 * password) and stored separately in its own SharedPreferences file so it
 * cannot be compared to the real gate hash.
 *
 * Canonical note: this legacy Java manager is still the authoritative path for
 * unlock-screen duress PIN verification and boot-persistent duress markers.
 * DecoyProfileManager is the newer coroutine/root orchestration helper and must
 * keep using the same marker files and preference keys until the two are merged.
 */
final class DuressPinManager {
    private static final String PREFS             = "duress_pin_gate";
    private static final String KEY_SALT          = "d_salt";
    private static final String KEY_IV            = "d_iv";
    private static final String KEY_CHECK         = "d_check";
    private static final String KEY_DECOY_USER_ID = "decoy_user_id";
    private static final String KEY_DURESS_ACTIVE = "duress_active";
    private static final String CHECK_TEXT        = "duress-sentinel-v1";
    private static final int    PBKDF2_ITERATIONS = 310_000;
    private static final int    KEY_BITS          = 256;

    /**
     * Plain-text marker files for reboot persistence. A legacy copy remains in
     * app filesDir, and a root-readable mirror lets Magisk read duress state
     * before the owner credential unlocks user 0.
     */
    private static final String MARKER_FILE  = "duress_active";   // existence = duress on
    private static final String UID_FILE     = "decoy_uid";       // contains the decoy user ID
    private static final String ROOT_MARKER_DIR = "/data/adb/modules/sentinel";
    private static final String ROOT_MARKER_FILE = ROOT_MARKER_DIR + "/" + MARKER_FILE;
    private static final String ROOT_UID_FILE = ROOT_MARKER_DIR + "/" + UID_FILE;

    private final SharedPreferences prefs;
    private final AuditLog          auditLog;
    private final Context           context;

    DuressPinManager(Context context) {
        this.context = context.getApplicationContext();
        prefs        = this.context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        auditLog     = new AuditLog(this.context);
    }

    /** Returns true if a duress PIN has been configured. */
    boolean isConfigured() {
        return prefs.contains(KEY_SALT) && prefs.contains(KEY_CHECK);
    }

    /** Save a new duress PIN (PBKDF2-encrypted). */
    void configure(char[] pin) throws Exception {
        byte[] salt = randomBytes(32);
        byte[] iv   = randomBytes(12);
        SecretKeySpec key = null;
        byte[] encrypted = null;
        byte[] checkBytes = null;
        try {
            key = deriveKey(pin, salt);
            checkBytes = CHECK_TEXT.getBytes("UTF-8");
            encrypted = encrypt(key, iv, checkBytes);
            prefs.edit()
                    .putString(KEY_SALT,  b64(salt))
                    .putString(KEY_IV,    b64(iv))
                    .putString(KEY_CHECK, b64(encrypted))
                    .apply();
            auditLog.append("DURESS_PIN", "Duress PIN configured");
        } finally {
            Arrays.fill(pin, '\0');
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            if (checkBytes != null) Arrays.fill(checkBytes, (byte) 0);
            if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
            if (key != null && key.getEncoded() != null) Arrays.fill(key.getEncoded(), (byte) 0);
        }
    }

    /** Remove duress PIN. */
    void clear() {
        prefs.edit()
                .remove(KEY_SALT).remove(KEY_IV).remove(KEY_CHECK)
                .remove(KEY_DECOY_USER_ID)
                .apply();
        clearDuressActive();
        auditLog.append("DURESS_PIN", "Duress PIN cleared");
    }

    /** Returns true if the supplied input matches the duress PIN. */
    boolean isDuress(char[] input) {
        if (!isConfigured()) return false;
        byte[] salt = null;
        byte[] iv = null;
        byte[] encrypted = null;
        byte[] decrypted = null;
        SecretKeySpec key = null;
        try {
            salt      = raw(prefs.getString(KEY_SALT, ""));
            iv        = raw(prefs.getString(KEY_IV, ""));
            encrypted = raw(prefs.getString(KEY_CHECK, ""));
            key = deriveKey(input, salt);
            decrypted = decrypt(key, iv, encrypted);
            String plaintext  = new String(decrypted, "UTF-8");
            return CHECK_TEXT.equals(plaintext);
        } catch (Exception ignored) {
            return false;
        } finally {
            Arrays.fill(input, '\0');
            if (salt != null) Arrays.fill(salt, (byte) 0);
            if (iv != null) Arrays.fill(iv, (byte) 0);
            if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
            if (decrypted != null) Arrays.fill(decrypted, (byte) 0);
            if (key != null && key.getEncoded() != null) Arrays.fill(key.getEncoded(), (byte) 0);
        }
    }

    /**
     * Execute duress response:
     *  1. Ensure a clean decoy Android user exists.
     *  2. Switch to it — the real user's data becomes invisible.
     *  3. Log the event (in the real user's audit log, which the attacker can't see).
     */
    void executeDuressResponse(Context ctx) {
        // ctx parameter is accepted for API compatibility but we always use
        // the stored application context to avoid stale Activity references.
        auditLog.append("DURESS_TRIGGERED", "Duress PIN entered — switching to decoy user");
        new Thread(() -> {
            try {
                int userId = getOrCreateDecoyUser();
                if (userId <= 0) {
                    auditLog.append("DURESS_ERROR", "Could not get or create decoy user — triggering fallback");
                    fallbackLockdown(context);
                    return;
                }
                writeDuressActive(userId);
                try { new UserSwitcherHardener(context).hide(); } catch (Exception ignored) {}

                RootCommandResult startResult = RootCommandExecutor.run(context, "duress start decoy user", "am start-user " + userId);
                if (!startResult.ok()) {
                    auditLog.append("DURESS_ERROR", "am start-user " + userId + " failed (" + startResult.stderr + ") — triggering fallback");
                    fallbackLockdown(context);
                    return;
                }

                RootCommandResult switchResult = RootCommandExecutor.run(context, "duress switch decoy user", "am switch-user " + userId);
                if (!switchResult.ok()) {
                    auditLog.append("DURESS_ERROR", "am switch-user " + userId + " failed (" + switchResult.stderr + ") — triggering fallback");
                    fallbackLockdown(context);
                    return;
                }

                auditLog.append("DURESS_SWITCHED", "Successfully switched to decoy user " + userId);
            } catch (Exception e) {
                auditLog.append("DURESS_ERROR", "Duress execution exception: " + e.getMessage());
                fallbackLockdown(context);
            }
        }).start();
    }

    /**
     * Call this when the owner returns to the real user.
     * Clears the reboot-persistence flag so the next boot is normal.
     */
    void clearDuressActive() {
        prefs.edit().putBoolean(KEY_DURESS_ACTIVE, false).apply();
        try {
            new File(context.getFilesDir(), MARKER_FILE).delete();
            new File(context.getFilesDir(), UID_FILE).delete();
        } catch (Exception ignored) {}
        clearRootDuressMarkers();
        auditLog.append("DURESS_CLEARED", "Duress state cleared — next reboot will be normal");
    }

    /** Returns true if a duress-triggered switch is currently active. */
    boolean isDuressActive() {
        return prefs.getBoolean(KEY_DURESS_ACTIVE, false);
    }

    // ── Marker file helpers ───────────────────────────────────────────────────

    private void writeDuressActive(int userId) {
        prefs.edit().putBoolean(KEY_DURESS_ACTIVE, true).apply();
        try {
            File dir = context.getFilesDir();
            // Marker: existence signals duress is active
            new File(dir, MARKER_FILE).createNewFile();
            // UID file: the boot script reads this to know which user to switch to
            try (FileWriter fw = new FileWriter(new File(dir, UID_FILE))) {
                fw.write(String.valueOf(userId));
            }
            writeRootDuressMarkers(userId);
        } catch (Exception e) {
            auditLog.append("DURESS_MARKER_ERR", "Could not write marker file: " + e.getMessage());
        }
    }

    private void writeRootDuressMarkers(int userId) {
        RootCommandResult result = RootCommandExecutor.run(
                context,
                "duress write root-readable boot markers",
                "mkdir -p '" + ROOT_MARKER_DIR + "'; "
                        + "printf active > '" + ROOT_MARKER_FILE + "'; "
                        + "printf '" + userId + "' > '" + ROOT_UID_FILE + "'; "
                        + "chmod 600 '" + ROOT_MARKER_FILE + "' '" + ROOT_UID_FILE + "'"
        );
        if (!result.ok()) {
            auditLog.append("DURESS_ROOT_MARKER_ERR", result.stderr);
        }
    }

    private void clearRootDuressMarkers() {
        RootCommandResult result = RootCommandExecutor.run(
                context,
                "duress clear root-readable boot markers",
                "rm -f '" + ROOT_MARKER_FILE + "' '" + ROOT_UID_FILE + "'"
        );
        if (!result.ok()) {
            auditLog.append("DURESS_ROOT_MARKER_CLEAR_ERR", result.stderr);
        }
    }

    // -------------------------------------------------------------------------

    private int getOrCreateDecoyUser() {
        // Use cached ID if the user still exists
        int cached = prefs.getInt(KEY_DECOY_USER_ID, -1);
        if (cached > 0 && userExists(cached)) {
            return cached;
        }
        // Create a PERSISTENT (non-ephemeral) decoy user so it survives reboots.
        // Name "User" — generic, indistinguishable from a normal secondary account.
        RootCommandResult create = RootCommandExecutor.run(context, "duress create decoy user", "pm create-user 'User'");
        int id = parseCreatedUserId(create.stdout);
        if (id > 0) {
            prefs.edit().putInt(KEY_DECOY_USER_ID, id).apply();
            // Start user so Android initialises its data partition
            RootCommandExecutor.run(context, "duress initialize decoy user", "am start-user " + id);
            // Seed the profile so it looks lived-in (runs in background, best-effort)
            new Thread(() -> {
                try { Thread.sleep(4000); } catch (InterruptedException ignored) {}
                new DecoyUserSeeder(context).seed(id);
            }).start();
        }
        return id;
    }

    /**
     * Pre-creates the decoy user so it exists and is seeded before any duress event.
     * Safe to call at registration time; idempotent if the user already exists.
     * Returns the user ID, or -1 on failure.
     */
    public int ensureDecoyUserExists() {
        return getOrCreateDecoyUser();
    }

    private boolean userExists(int userId) {
        String users = RootCommandExecutor.run(context, "duress list users", "pm list users").stdout;
        return users.contains("UserInfo{" + userId + ":");
    }

    private int parseCreatedUserId(String output) {
        // "Success: created user id 10"
        try {
            String[] parts = output.trim().split("\\s+");
            return Integer.parseInt(parts[parts.length - 1]);
        } catch (Exception e) {
            return -1;
        }
    }

    private void fallbackLockdown(Context context) {
        // If decoy user fails: destroy keys and lock screen — attacker sees locked phone
        auditLog.append("DURESS_FALLBACK", "Could not switch user — destroying keys and locking");
        new KeyDestroyer().destroyAll();
        RootCommandExecutor.batch(context, "duress fallback lockdown", new String[]{
                "settings put global adb_enabled 0",
                "svc usb setFunctions none",
                "echo '' > /data/misc/adb/adb_keys",
                "am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS"
        });
    }

    // -------------------------------------------------------------------------

    private SecretKeySpec deriveKey(char[] pin, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(pin, salt, PBKDF2_ITERATIONS, KEY_BITS);
        byte[] keyBytes = SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
        try {
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private byte[] encrypt(SecretKeySpec key, byte[] iv, byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(plain);
    }

    private byte[] decrypt(SecretKeySpec key, byte[] iv, byte[] cipher) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(cipher);
    }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    /** Returns the cached decoy user ID, or -1 if none has been created yet. */
    int cachedDecoyUserId() {
        return prefs.getInt(KEY_DECOY_USER_ID, -1);
    }

    private static String b64(byte[] v) { return Base64.encodeToString(v, Base64.NO_WRAP); }
    private static byte[] raw(String v)  { return Base64.decode(v, Base64.NO_WRAP); }
}
