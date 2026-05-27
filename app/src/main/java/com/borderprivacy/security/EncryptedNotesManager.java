package com.borderprivacy.security;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM encrypted notes stored in app's private files dir under "notes/".
 * Each note is a separate JSON file: { id, title, iv, salt, encrypted, createdMs, updatedMs }.
 * Key derived from user's app password via PBKDF2-SHA256 (310k iterations).
 */
final class EncryptedNotesManager {

    private static final int    PBKDF2_ITERS = 310_000;
    private static final int    KEY_BITS     = 256;
    private static final int    GCM_TAG_BITS = 128;
    private static final int    IV_BYTES     = 12;
    private static final int    SALT_BYTES   = 32;

    private final File notesDir;

    EncryptedNotesManager(Context context) {
        notesDir = new File(context.getFilesDir(), "notes");
        //noinspection ResultOfMethodCallIgnored
        notesDir.mkdirs();
    }

    /** Save a new note or overwrite existing by id. Returns the note id. */
    String save(String id, String title, String plaintext, char[] password) throws Exception {
        if (id == null || id.isEmpty()) id = UUID.randomUUID().toString();

        byte[] salt = new byte[SALT_BYTES];
        byte[] iv   = new byte[IV_BYTES];
        new SecureRandom().nextBytes(salt);
        new SecureRandom().nextBytes(iv);

        byte[] keyBytes = deriveKey(password, salt);
        Cipher cipher   = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        JSONObject note = new JSONObject()
                .put("id",        id)
                .put("title",     title)
                .put("salt",      hexStr(salt))
                .put("iv",        hexStr(iv))
                .put("encrypted", hexStr(encrypted))
                .put("createdMs", System.currentTimeMillis())
                .put("updatedMs", System.currentTimeMillis());

        File f = new File(notesDir, id + ".json");
        // Preserve createdMs if updating
        if (f.exists()) {
            try {
                JSONObject existing = new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
                note.put("createdMs", existing.optLong("createdMs", System.currentTimeMillis()));
            } catch (Exception ignored) {}
        }
        Files.write(f.toPath(), note.toString().getBytes(StandardCharsets.UTF_8));
        return id;
    }

    /** Decrypt and return note plaintext. */
    String load(String id, char[] password) throws Exception {
        File f = new File(notesDir, id + ".json");
        if (!f.exists()) throw new IllegalArgumentException("Note not found: " + id);

        JSONObject note    = new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
        byte[] salt        = hexBytes(note.getString("salt"));
        byte[] iv          = hexBytes(note.getString("iv"));
        byte[] encrypted   = hexBytes(note.getString("encrypted"));

        byte[] keyBytes    = deriveKey(password, salt);
        Cipher cipher      = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }

    /** Delete a note by id. */
    boolean delete(String id) {
        return new File(notesDir, id + ".json").delete();
    }

    /** List all note metadata (id, title, updatedMs) without decrypting. */
    JSONArray listNotes() {
        JSONArray list = new JSONArray();
        File[] files = notesDir.listFiles((d, name) -> name.endsWith(".json"));
        if (files == null) return list;
        for (File f : files) {
            try {
                JSONObject note = new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
                list.put(new JSONObject()
                        .put("id",        note.optString("id"))
                        .put("title",     note.optString("title"))
                        .put("updatedMs", note.optLong("updatedMs"))
                        .put("createdMs", note.optLong("createdMs")));
            } catch (Exception ignored) {}
        }
        return list;
    }

    int noteCount() {
        File[] files = notesDir.listFiles((d, name) -> name.endsWith(".json"));
        return files == null ? 0 : files.length;
    }

    // ── Crypto helpers ──────────────────────────────────────────────────────────

    private static byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERS, KEY_BITS);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
    }

    private static String hexStr(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) sb.append(String.format("%02x", v));
        return sb.toString();
    }

    private static byte[] hexBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        return out;
    }
}
