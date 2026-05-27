package com.borderprivacy.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

final class TrustedUpdateManager {
    interface Callback {
        void onResult(JSONObject result);
    }

    private static final String PREFS = "trusted_updates";
    private static final String UPDATE_SERVER_IP = "update_server_ip";
    private static final String LAST_CHECK = "last_update_check_ms";
    private static final String NONCES = "seen_command_nonces";
    private static final long DAY_MS = 86400000L;

    private final Context context;
    private final RootShell rootShell = new RootShell();
    private final AuditLog auditLog;
    private final SharedPreferences prefs;
    private final PublicKey trustedPublicKey;

    TrustedUpdateManager(Context context) throws Exception {
        this.context = context.getApplicationContext();
        this.auditLog = new AuditLog(context);
        this.prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        this.trustedPublicKey = loadTrustedPublicKey();
    }

    long lastCheckMs() {
        return prefs.getLong(LAST_CHECK, 0L);
    }

    String configuredServerIp() {
        return prefs.getString(UPDATE_SERVER_IP, "");
    }

    void setConfiguredServerIp(String value) {
        prefs.edit().putString(UPDATE_SERVER_IP, value.trim()).apply();
    }

    boolean shouldAutoCheck() {
        return System.currentTimeMillis() - lastCheckMs() > DAY_MS;
    }

    void checkAsync(Callback callback) {
        new Thread(() -> {
            try {
                callback.onResult(checkForUpdate());
            } catch (Exception e) {
                callback.onResult(error("Update check failed", e.toString()));
            }
        }).start();
    }

    JSONObject checkForUpdate() throws Exception {
        String base = resolveServer();
        prefs.edit().putLong(LAST_CHECK, System.currentTimeMillis()).apply();
        JSONObject command = checkPendingCommand(base);
        JSONObject manifest = getJson(base + "/check");
        manifest.put("server", base);
        manifest.put("commandEnvelope", command);
        if (!manifest.optBoolean("available", false)) {
            return manifest.put("status", "Up to date.");
        }
        int serverCode = manifest.optInt("versionCode", 0);
        if (serverCode > BuildConfig.VERSION_CODE) {
            return manifest.put("updateAvailable", true);
        }
        return manifest.put("updateAvailable", false).put("status", "Up to date.");
    }

    JSONObject downloadVerifyAndInstall(String server) throws Exception {
        File zip = new File(context.getCacheDir(), "trusted_update.zip");
        download(server + "/package", zip);
        VerifiedPackage verified = verifyPackage(zip);
        File target = new File(context.getFilesDir(), "pending_update.apk");
        try (FileOutputStream out = new FileOutputStream(target)) {
            out.write(verified.apk);
        }
        RootShell.Result install = rootShell.run("pm install -r " + shellQuote(target.getAbsolutePath()), 120000);
        zip.delete();
        target.delete();
        if (!install.ok()) {
            auditLog.append("update_install_failed", install.stderr);
            return error("Install failed", install.stderr);
        }
        auditLog.append("update_installed", verified.manifest.toString());
        return verified.manifest.put("installed", true).put("message", "Update installed. Restarting...");
    }

    JSONObject verifyPendingCommand(JSONObject envelope) {
        try {
            if (envelope == null || !envelope.optBoolean("available", false)) {
                return new JSONObject().put("available", false);
            }
            JSONObject command = envelope.getJSONObject("command");
            byte[] commandBytes = envelope.has("command_raw")
                    ? Base64.getMimeDecoder().decode(envelope.getString("command_raw"))
                    : command.toString().getBytes(StandardCharsets.UTF_8);
            byte[] signature = hex(envelope.getString("signature"));
            if (!verify(commandBytes, signature)) {
                return error("Command rejected", "Signature verification failed");
            }
            Instant timestamp = OffsetDateTime.parse(command.getString("timestamp")).toInstant();
            long ageMs = Math.abs(System.currentTimeMillis() - timestamp.toEpochMilli());
            if (ageMs > 600000L) {
                return error("Command rejected", "Command timestamp is outside the 10 minute window");
            }
            String nonce = command.getString("nonce");
            if (nonceSeen(nonce)) {
                return error("Command rejected", "Nonce was already used");
            }
            rememberNonce(nonce);
            auditLog.append("trusted_command_verified", command.toString());
            return new JSONObject().put("verified", true).put("command", command);
        } catch (Exception e) {
            return error("Command rejected", e.toString());
        }
    }

    private JSONObject checkPendingCommand(String base) {
        try {
            return verifyPendingCommand(getJson(base + "/command"));
        } catch (Exception e) {
            return error("Command check failed", e.toString());
        }
    }

    private String resolveServer() throws Exception {
        String[] candidates = {
                "http://192.168.42.1:44444",
                "http://192.168.43.1:44444",
                configuredServerIp().startsWith("http") ? configuredServerIp() : "http://" + configuredServerIp() + ":44444"
        };
        for (String candidate : candidates) {
            if (candidate.contains("://:")) {
                continue;
            }
            try {
                getJson(candidate + "/check");
                return candidate;
            } catch (Exception ignored) {
            }
        }
        throw new java.io.IOException("No trusted update server reachable.");
    }

    private VerifiedPackage verifyPackage(File zipFile) throws Exception {
        byte[] apk = null;
        byte[] apkSig = null;
        byte[] manifestBytes = null;
        byte[] manifestSig = null;
        byte[] manifestB64 = null;
        try (ZipFile zip = new ZipFile(zipFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                byte[] data = readAll(zip.getInputStream(entry));
                if ("app.apk".equals(entry.getName())) apk = data;
                if ("signature.bin".equals(entry.getName())) apkSig = data;
                if ("manifest.json".equals(entry.getName())) manifestBytes = data;
                if ("manifest.b64".equals(entry.getName())) manifestB64 = data;
                if ("manifest.sig".equals(entry.getName())) manifestSig = data;
            }
        }
        if (apk == null || apkSig == null || manifestBytes == null || manifestSig == null) {
            throw new SecurityException("Update package is missing required files.");
        }
        if (manifestB64 != null) {
            manifestBytes = Base64.getMimeDecoder().decode(manifestB64);
        }
        JSONObject manifest = new JSONObject(new String(manifestBytes, StandardCharsets.UTF_8));
        String expected = manifest.getString("sha256");
        String actual = sha256(apk);
        if (!expected.equalsIgnoreCase(actual)) {
            throw new SecurityException("APK SHA-256 mismatch.");
        }
        if (!verify(apk, apkSig)) {
            throw new SecurityException("APK signature verification failed.");
        }
        if (!verify(manifestBytes, manifestSig)) {
            throw new SecurityException("Manifest signature verification failed.");
        }
        return new VerifiedPackage(apk, manifest);
    }

    private PublicKey loadTrustedPublicKey() throws Exception {
        int id = context.getResources().getIdentifier("trust_public_key", "raw", context.getPackageName());
        if (id == 0) {
            throw new IllegalStateException("Missing res/raw/trust_public_key.der. Run tools/generate_trust_keys.py first.");
        }
        byte[] encoded = readAll(context.getResources().openRawResource(id));
        byte[] der = Base64.getMimeDecoder().decode(encoded);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private JSONObject getJson(String url) throws Exception {
        return new JSONObject(new String(getBytes(url), StandardCharsets.UTF_8));
    }

    private void download(String url, File outFile) throws Exception {
        try (FileOutputStream out = new FileOutputStream(outFile)) {
            out.write(getBytes(url));
        }
    }

    private byte[] getBytes(String url) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        connection.setRequestMethod("GET");
        int code = connection.getResponseCode();
        if (code < 200 || code > 299) {
            throw new java.io.IOException("HTTP " + code + " from " + url);
        }
        return readAll(connection.getInputStream());
    }

    private boolean verify(byte[] data, byte[] signatureBytes) throws Exception {
        Signature signature = Signature.getInstance("RSASSA-PSS");
        signature.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
        signature.initVerify(trustedPublicKey);
        signature.update(data);
        return signature.verify(signatureBytes);
    }

    private boolean nonceSeen(String nonce) {
        String stored = prefs.getString(NONCES, "");
        for (String item : stored.split(",")) {
            if (nonce.equals(item)) {
                return true;
            }
        }
        return false;
    }

    private void rememberNonce(String nonce) {
        ArrayDeque<String> values = new ArrayDeque<>();
        String stored = prefs.getString(NONCES, "");
        for (String item : stored.split(",")) {
            if (!item.isEmpty()) values.add(item);
        }
        values.addFirst(nonce);
        while (values.size() > 20) values.removeLast();
        prefs.edit().putString(NONCES, String.join(",", values)).apply();
    }

    private static JSONObject error(String title, String detail) {
        try {
            return new JSONObject().put("error", title).put("detail", detail);
        } catch (Exception ignored) {
            return new JSONObject();
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (InputStream input = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) >= 0) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder builder = new StringBuilder();
        for (byte b : hash) builder.append(String.format("%02x", b));
        return builder.toString();
    }

    private static byte[] hex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static final class VerifiedPackage {
        final byte[] apk;
        final JSONObject manifest;

        VerifiedPackage(byte[] apk, JSONObject manifest) {
            this.apk = apk;
            this.manifest = manifest;
        }
    }
}
