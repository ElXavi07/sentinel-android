package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import org.json.JSONObject;

import java.security.SecureRandom;
import java.security.spec.KeySpec;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class AppPasswordGate {
    private static final String PREFS = "app_password_gate";
    private static final String SALT = "salt";
    private static final String IV = "iv";
    private static final String CHECK = "check";
    private static final String FAILS = "fails";
    private static final String LOCK_UNTIL = "lock_until";
    private static final int KEY_BITS = 256;
    private static final int PBKDF2_ITERATIONS = 310000;
    private static final String CHECK_TEXT = "border-privacy-unlock-v1";

    private final SharedPreferences prefs;
    private final SecureRandom random = new SecureRandom();

    AppPasswordGate(Context context) {
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    boolean isConfigured() {
        return prefs.contains(SALT) && prefs.contains(IV) && prefs.contains(CHECK);
    }

    long lockoutRemainingMs() {
        return Math.max(0L, prefs.getLong(LOCK_UNTIL, 0L) - System.currentTimeMillis());
    }

    int failedAttempts() {
        return prefs.getInt(FAILS, 0);
    }

    void configure(char[] password) throws Exception {
        byte[] salt = randomBytes(32);
        byte[] iv = randomBytes(12);
        SecretKeySpec key = deriveKey(password, salt);
        byte[] encrypted = encrypt(key, iv, CHECK_TEXT.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        prefs.edit()
                .putString(SALT, b64(salt))
                .putString(IV, b64(iv))
                .putString(CHECK, b64(encrypted))
                .putInt(FAILS, 0)
                .putLong(LOCK_UNTIL, 0L)
                .apply();
    }

    boolean unlock(char[] password) {
        if (lockoutRemainingMs() > 0) {
            return false;
        }
        try {
            byte[] salt = raw(prefs.getString(SALT, ""));
            byte[] iv = raw(prefs.getString(IV, ""));
            byte[] encrypted = raw(prefs.getString(CHECK, ""));
            SecretKeySpec key = deriveKey(password, salt);
            String plaintext = new String(decrypt(key, iv, encrypted), java.nio.charset.StandardCharsets.UTF_8);
            if (CHECK_TEXT.equals(plaintext)) {
                prefs.edit().putInt(FAILS, 0).putLong(LOCK_UNTIL, 0L).apply();
                return true;
            }
        } catch (Exception ignored) {
        }
        registerFailure();
        return false;
    }

    JSONObject status() throws Exception {
        return new JSONObject()
                .put("configured", isConfigured())
                .put("kdf", "PBKDF2WithHmacSHA256")
                .put("iterations", PBKDF2_ITERATIONS)
                .put("keyBits", KEY_BITS)
                .put("cipher", "AES-256-GCM")
                .put("failedAttempts", failedAttempts())
                .put("lockoutRemainingMs", lockoutRemainingMs());
    }

    private void registerFailure() {
        int fails = prefs.getInt(FAILS, 0) + 1;
        long delayMs = 0;
        if (fails >= 3) {
            int capped = Math.min(fails - 2, 8);
            delayMs = (long) Math.pow(2, capped) * 30000L;
        }
        prefs.edit()
                .putInt(FAILS, fails)
                .putLong(LOCK_UNTIL, System.currentTimeMillis() + delayMs)
                .apply();
    }

    private SecretKeySpec deriveKey(char[] password, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, KEY_BITS);
        byte[] keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }

    private byte[] encrypt(SecretKeySpec key, byte[] iv, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(plaintext);
    }

    private byte[] decrypt(SecretKeySpec key, byte[] iv, byte[] ciphertext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(ciphertext);
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static String b64(byte[] value) {
        return Base64.encodeToString(value, Base64.NO_WRAP);
    }

    private static byte[] raw(String value) {
        return Base64.decode(value, Base64.NO_WRAP);
    }
}
