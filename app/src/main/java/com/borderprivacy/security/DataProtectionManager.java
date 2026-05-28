package com.borderprivacy.security;

import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class DataProtectionManager {
    private static final String ALG = "AES/GCM/NoPadding";
    private final CryptoStore cryptoStore;

    DataProtectionManager(CryptoStore cryptoStore) {
        this.cryptoStore = cryptoStore;
    }

    byte[] encryptWithClassA(byte[] plaintext) throws Exception {
        Cipher cipher = createEncryptCipher();
        return wrap(cipher.getIV(), cipher.doFinal(plaintext)).toString().getBytes(StandardCharsets.UTF_8);
    }

    byte[] encryptWithClassA(byte[] plaintext, BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        Cipher cipher = cryptoObject == null ? null : cryptoObject.getCipher();
        if (cipher == null) {
            return encryptWithClassA(plaintext);
        }
        return wrap(cipher.getIV(), cipher.doFinal(plaintext)).toString().getBytes(StandardCharsets.UTF_8);
    }

    byte[] decryptWithClassA(byte[] ciphertext, BiometricPrompt.CryptoObject cryptoObject) throws Exception {
        Cipher cipher = cryptoObject == null ? null : cryptoObject.getCipher();
        if (cipher == null) {
            JSONObject wrapped = new JSONObject(new String(ciphertext, StandardCharsets.UTF_8));
            cipher = createDecryptCipher(wrapped.getString("iv"));
        }
        JSONObject wrapped = new JSONObject(new String(ciphertext, StandardCharsets.UTF_8));
        return cipher.doFinal(Base64.decode(wrapped.getString("ciphertext"), Base64.NO_WRAP));
    }

    boolean isClassAAvailable() {
        try {
            createEncryptCipher();
            return true;
        } catch (UserNotAuthenticatedException e) {
            return false;
        } catch (Exception ignored) {
            return false;
        }
    }

    BiometricPrompt.CryptoObject createEncryptCryptoObject() throws Exception {
        return new BiometricPrompt.CryptoObject(createEncryptCipher());
    }

    BiometricPrompt.CryptoObject createDecryptCryptoObject(byte[] ciphertext) throws Exception {
        JSONObject wrapped = new JSONObject(new String(ciphertext, StandardCharsets.UTF_8));
        return new BiometricPrompt.CryptoObject(createDecryptCipher(wrapped.getString("iv")));
    }

    private Cipher createEncryptCipher() throws Exception {
        SecretKey key = cryptoStore.getOrCreateClassAKey();
        Cipher cipher = Cipher.getInstance(ALG);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    private Cipher createDecryptCipher(String iv) throws Exception {
        SecretKey key = cryptoStore.getOrCreateClassAKey();
        Cipher cipher = Cipher.getInstance(ALG);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)));
        return cipher;
    }

    private JSONObject wrap(byte[] iv, byte[] ciphertext) throws Exception {
        return new JSONObject()
                .put("version", 1)
                .put("protectionClass", "A")
                .put("alg", ALG)
                .put("api", Build.VERSION.SDK_INT)
                .put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                .put("ciphertext", Base64.encodeToString(ciphertext, Base64.NO_WRAP));
    }
}
