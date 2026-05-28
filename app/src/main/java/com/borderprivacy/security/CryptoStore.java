package com.borderprivacy.security;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

public final class CryptoStore {
    enum KeySecurityLevel {
        STRONGBOX,
        TEE,
        SOFTWARE
    }

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String HMAC_ALIAS = "border_privacy_hmac";
    private static final String AES_ALIAS = "border_privacy_aes";
    static final String CLASS_A_ALIAS = "dp_class_a";

    String sign(String payload) throws Exception {
        SecretKey key = getOrCreateHmacKey();
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return Base64.encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    boolean verify(String payload, String signature) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.isEqual(sign(payload).getBytes(StandardCharsets.UTF_8), signature.getBytes(StandardCharsets.UTF_8));
    }

    JSONObject encryptJson(JSONObject payload) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateAesKey());
        byte[] ciphertext = cipher.doFinal(payload.toString().getBytes(StandardCharsets.UTF_8));
        return new JSONObject()
                .put("version", 1)
                .put("alg", "AES/GCM/NoPadding")
                .put("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                .put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP));
    }

    KeySecurityLevel getKeySecurityLevel() {
        try {
            return securityLevelForKey(getOrCreateAesKey());
        } catch (Exception ignored) {
            return KeySecurityLevel.SOFTWARE;
        }
    }

    String getKeySecurityLabel() {
        KeySecurityLevel level = getKeySecurityLevel();
        if (level == KeySecurityLevel.STRONGBOX) {
            return "Hardware-secured keys (StrongBox)";
        }
        if (level == KeySecurityLevel.TEE) {
            return "Hardware-secured keys (TEE)";
        }
        return "Software keys - no hardware security";
    }

    SecretKey getOrCreateClassAKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
        if (keyStore.containsAlias(CLASS_A_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) keyStore.getEntry(CLASS_A_ALIAS, null)).getSecretKey();
        }
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                CLASS_A_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationValidityDurationSeconds(-1)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 28) {
            builder.setUnlockedDeviceRequired(true);
        }
        return generateAesWithStrongBoxFallback(builder, "Class A data protection");
    }

    private SecretKey getOrCreateHmacKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
        if (keyStore.containsAlias(HMAC_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) keyStore.getEntry(HMAC_ALIAS, null)).getSecretKey();
        }
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                HMAC_ALIAS,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setDigests(KeyProperties.DIGEST_SHA256);
        return generateHmacWithStrongBoxFallback(builder, "baseline signing");
    }

    private SecretKey getOrCreateAesKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
        if (keyStore.containsAlias(AES_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) keyStore.getEntry(AES_ALIAS, null)).getSecretKey();
        }
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                AES_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);
        return generateAesWithStrongBoxFallback(builder, "travel manifest encryption");
    }

    private SecretKey generateAesWithStrongBoxFallback(KeyGenParameterSpec.Builder builder, String purpose) throws Exception {
        try {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
            generator.init(builder.setIsStrongBoxBacked(true).build());
            return generator.generateKey();
        } catch (StrongBoxUnavailableException | java.security.InvalidAlgorithmParameterException e) {
            android.util.Log.i("PrivacyLock", "StrongBox unavailable for " + purpose + "; falling back to TEE Android Keystore: " + e);
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
            generator.init(builder.setIsStrongBoxBacked(false).build());
            return generator.generateKey();
        }
    }

    private SecretKey generateHmacWithStrongBoxFallback(KeyGenParameterSpec.Builder builder, String purpose) throws Exception {
        try {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE);
            generator.init(builder.setIsStrongBoxBacked(true).build());
            return generator.generateKey();
        } catch (StrongBoxUnavailableException | java.security.InvalidAlgorithmParameterException e) {
            android.util.Log.i("PrivacyLock", "StrongBox unavailable for " + purpose + "; falling back to TEE Android Keystore: " + e);
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE);
            generator.init(builder.setIsStrongBoxBacked(false).build());
            return generator.generateKey();
        }
    }

    private KeySecurityLevel securityLevelForKey(SecretKey key) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
        KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
        if (Build.VERSION.SDK_INT >= 31) {
            int level = info.getSecurityLevel();
            if (level == KeyProperties.SECURITY_LEVEL_STRONGBOX) {
                return KeySecurityLevel.STRONGBOX;
            }
            if (level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) {
                return KeySecurityLevel.TEE;
            }
            return KeySecurityLevel.SOFTWARE;
        }
        return info.isInsideSecureHardware() ? KeySecurityLevel.TEE : KeySecurityLevel.SOFTWARE;
    }
}
