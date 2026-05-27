package com.borderprivacy.security;

import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

final class LicenseManager {
    private static final String TAG = "PrivacyLockLicense";
    private static final String LICENSE_FILE = "license.lic";
    private static final String PREF_LICENSE_VALID = "license_valid";
    private static final String APP_ID = "privacy_lock";
    private static final int MIN_SCHEMA_VERSION = 1;

    String getDeviceId(Context ctx) {
        try {
            String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            String source = androidId + "|" + Build.BOARD + "|" + Build.HARDWARE;
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(source.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) {
                out.append(String.format(Locale.US, "%02x", b));
            }
            return out.toString();
        } catch (Exception e) {
            return "unavailable";
        }
    }

    LicenseStatus verify(Context ctx) {
        try {
            File file = licenseFile(ctx);
            if (!file.exists()) {
                return LicenseStatus.NOT_FOUND;
            }
            JSONObject license = new JSONObject(new String(readAll(ctx, Uri.fromFile(file)), java.nio.charset.StandardCharsets.UTF_8));
            if (!verifySignature(ctx, license)) {
                return LicenseStatus.INVALID_SIGNATURE;
            }
            JSONObject signedLicense = signedPayload(license);
            if (!APP_ID.equals(signedLicense.optString("app_id", APP_ID))) {
                return LicenseStatus.INVALID_SIGNATURE;
            }
            int schemaVersion = signedLicense.optInt("schema_version", MIN_SCHEMA_VERSION);
            if (schemaVersion < MIN_SCHEMA_VERSION) {
                return LicenseStatus.INVALID_SIGNATURE;
            }
            if (!getDeviceId(ctx).equals(signedLicense.optString("device_id"))) {
                return LicenseStatus.WRONG_DEVICE;
            }
            if (expired(signedLicense.optString("expiry"))) {
                return LicenseStatus.EXPIRED;
            }
            ctx.getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                    .edit().putBoolean(PREF_LICENSE_VALID, true).apply();
            return LicenseStatus.VALID;
        } catch (Exception e) {
            Log.e(TAG, "License verify failed", e);
            return LicenseStatus.INVALID_SIGNATURE;
        }
    }

    boolean importLicense(Context ctx, Uri licenseUri) {
        return importLicenseStatus(ctx, licenseUri) == LicenseStatus.VALID;
    }

    LicenseStatus importLicenseStatus(Context ctx, Uri licenseUri) {
        try {
            byte[] data = readAll(ctx, licenseUri);
            File out = licenseFile(ctx);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(data);
            }
            LicenseStatus status = verify(ctx);
            if (status != LicenseStatus.VALID) {
                out.delete();
                return status;
            }
            return LicenseStatus.VALID;
        } catch (Exception e) {
            Log.e(TAG, "License import failed", e);
            return LicenseStatus.INVALID_SIGNATURE;
        }
    }

    String getBuyerName(Context ctx) {
        JSONObject license = readLicense(ctx);
        try {
            return license == null ? null : signedPayload(license).optString("buyer_name", null);
        } catch (Exception e) {
            return null;
        }
    }

    String getExpiry(Context ctx) {
        JSONObject license = readLicense(ctx);
        try {
            return license == null ? null : signedPayload(license).optString("expiry", null);
        } catch (Exception e) {
            return null;
        }
    }

    JSONObject details(Context ctx) throws Exception {
        JSONObject license = readLicense(ctx);
        if (license == null) {
            return new JSONObject()
                    .put("status", verify(ctx).name())
                    .put("deviceId", getDeviceId(ctx));
        }
        return signedPayload(license).put("status", verify(ctx).name()).put("deviceId", getDeviceId(ctx));
    }

    private boolean verifySignature(Context ctx, JSONObject license) throws Exception {
        String signatureValue = license.optString("signature", "");
        if (signatureValue.isEmpty()) {
            return false;
        }
        PublicKey key = publicKey(ctx);
        if (key == null) {
            return false;
        }
        Signature signature = rsaPssSha256Signature();
        signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        signature.initVerify(key);
        String signedPayload = license.optString("signed_payload", "");
        if (!signedPayload.isEmpty()) {
            signature.update(Base64.decode(signedPayload, Base64.NO_WRAP));
        } else {
            signature.update(canonical(license).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return signature.verify(Base64.decode(signatureValue, Base64.NO_WRAP));
    }

    private Signature rsaPssSha256Signature() throws Exception {
        try {
            return Signature.getInstance("RSASSA-PSS");
        } catch (java.security.NoSuchAlgorithmException ignored) {
            return Signature.getInstance("SHA256withRSA/PSS");
        }
    }

    private JSONObject signedPayload(JSONObject license) throws Exception {
        String signedPayload = license.optString("signed_payload", "");
        if (signedPayload.isEmpty()) {
            return license;
        }
        byte[] payload = Base64.decode(signedPayload, Base64.NO_WRAP);
        return new JSONObject(new String(payload, java.nio.charset.StandardCharsets.UTF_8));
    }

    private String canonical(JSONObject license) throws Exception {
        List<String> keys = new ArrayList<>();
        java.util.Iterator<String> iterator = license.keys();
        while (iterator.hasNext()) {
            String key = iterator.next();
            if (!"signature".equals(key) && !"signed_payload".equals(key)) {
                keys.add(key);
            }
        }
        Collections.sort(keys);
        StringBuilder builder = new StringBuilder();
        builder.append('{');
        for (String key : keys) {
            if (builder.length() > 1) {
                builder.append(',');
            }
            builder.append(JSONObject.quote(key)).append(':').append(jsonValue(license.get(key)));
        }
        builder.append('}');
        return builder.toString();
    }

    private String jsonValue(Object value) throws Exception {
        if (value == null || value == JSONObject.NULL) {
            return "null";
        }
        if (value instanceof Number || value instanceof Boolean) {
            return String.valueOf(value);
        }
        return JSONObject.quote(String.valueOf(value));
    }

    private boolean expired(String expiry) throws Exception {
        if (expiry == null || expiry.isEmpty() || "lifetime".equalsIgnoreCase(expiry)) {
            return false;
        }
        Date date = new SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(expiry);
        return date != null && System.currentTimeMillis() > date.getTime() + 86_400_000L;
    }

    private PublicKey publicKey(Context ctx) throws Exception {
        int id = ctx.getResources().getIdentifier("license_public_key", "raw", ctx.getPackageName());
        if (id == 0) {
            return null;
        }
        byte[] der;
        try (java.io.InputStream in = ctx.getResources().openRawResource(id)) {
            der = readAll(in);
        }
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private boolean publicKeyAvailable(Context ctx) {
        return ctx.getResources().getIdentifier("license_public_key", "raw", ctx.getPackageName()) != 0;
    }

    private JSONObject readLicense(Context ctx) {
        try {
            File file = licenseFile(ctx);
            if (!file.exists()) {
                return null;
            }
            return new JSONObject(new String(readAll(ctx, Uri.fromFile(file)), java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    private File licenseFile(Context ctx) {
        return new File(ctx.getFilesDir(), LICENSE_FILE);
    }

    private byte[] readAll(Context ctx, Uri uri) throws Exception {
        try (java.io.InputStream in = ctx.getContentResolver().openInputStream(uri)) {
            return readAll(in);
        }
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
