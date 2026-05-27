package com.borderprivacy.security;

import android.content.Context;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.SecureRandom;

final class EncryptedVault {
    private final Context context;
    private final DataProtectionManager protectionManager;
    private final File vaultDir;

    EncryptedVault(Context context) {
        this.context = context.getApplicationContext();
        this.protectionManager = new DataProtectionManager(new CryptoStore());
        this.vaultDir = new File(this.context.getFilesDir(), "vault");
        if (!vaultDir.exists()) {
            vaultDir.mkdirs();
        }
    }

    JSONObject addFile(Uri sourceUri, String displayName) throws Exception {
        byte[] data;
        try (java.io.InputStream in = context.getContentResolver().openInputStream(sourceUri)) {
            if (in == null) {
                throw new java.io.FileNotFoundException("Could not open selected file");
            }
            data = readAll(in);
        }
        String id = "vault_" + System.currentTimeMillis() + "_" + Math.abs(displayName.hashCode());
        byte[] encrypted = protectionManager.encryptWithClassA(data);
        File out = new File(vaultDir, id + ".bin");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(encrypted);
        }
        JSONArray index = listFiles();
        index.put(new JSONObject()
                .put("id", id)
                .put("name", displayName)
                .put("size", data.length)
                .put("addedMs", System.currentTimeMillis()));
        writeIndex(index);
        return new JSONObject().put("id", id).put("name", displayName).put("size", data.length);
    }

    JSONArray listFiles() throws VaultAccessException {
        try {
            File index = indexFile();
            if (!index.exists()) {
                return new JSONArray();
            }
            byte[] encrypted;
            try (FileInputStream fis = new FileInputStream(index)) {
                encrypted = readAll(fis);
            }
            byte[] plain = protectionManager.decryptWithClassA(encrypted, null);
            return new JSONArray(new String(plain, java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new VaultAccessException("Failed to read vault index: " + e.getMessage(), e);
        }
    }

    JSONObject exportFile(String vaultId, File destination) throws Exception {
        File source = new File(vaultDir, vaultId + ".bin");
        byte[] encrypted;
        try (FileInputStream fis = new FileInputStream(source)) {
            encrypted = readAll(fis);
        }
        byte[] plain = protectionManager.decryptWithClassA(encrypted, null);
        try (FileOutputStream fos = new FileOutputStream(destination)) {
            fos.write(plain);
        }
        return new JSONObject().put("exported", destination.getAbsolutePath()).put("bytes", plain.length);
    }

    boolean deleteFile(String vaultId) {
        File file = new File(vaultDir, vaultId + ".bin");
        if (!file.exists()) {
            return false;
        }
        try {
            SecureRandom random = new SecureRandom();
            byte[] buffer = new byte[(int) Math.min(file.length(), 1024 * 1024)];
            for (int pass = 0; pass < 3; pass++) {
                random.nextBytes(buffer);
                try (FileOutputStream fos = new FileOutputStream(file, false)) {
                    long remaining = file.length();
                    while (remaining > 0) {
                        int len = (int) Math.min(buffer.length, remaining);
                        fos.write(buffer, 0, len);
                        remaining -= len;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return file.delete();
    }

    boolean isLocked() {
        return !protectionManager.isClassAAvailable();
    }

    private void writeIndex(JSONArray index) throws Exception {
        byte[] encrypted = protectionManager.encryptWithClassA(index.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        try (FileOutputStream fos = new FileOutputStream(indexFile())) {
            fos.write(encrypted);
        }
    }

    private File indexFile() {
        return new File(vaultDir, "index.json");
    }

    private byte[] readAll(java.io.InputStream in) throws Exception {
        try (java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }
}
