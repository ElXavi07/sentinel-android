package com.borderprivacy.security;

import java.security.KeyStore;
import java.util.Enumeration;

/**
 * Destroys all Sentinel Privacy keys in the Android Keystore.
 *
 * Once called, all vault files are PERMANENTLY unreadable — no brute force
 * possible because there is nothing left to brute force. This is the final
 * protection layer before a device image is taken.
 *
 * Call this BEFORE reboot -p in EmergencyPowerOff so the BFU state has
 * already-destroyed keys, not just encrypted-but-intact keys.
 */
final class KeyDestroyer {

    /** Destroy every key this app owns in the AndroidKeyStore. */
    boolean destroyAll() {
        boolean allOk = true;
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                try {
                    ks.deleteEntry(alias);
                } catch (Exception e) {
                    allOk = false;
                }
            }
        } catch (Exception e) {
            allOk = false;
        }
        return allOk;
    }

    /** Destroy only the known Sentinel Privacy key aliases (faster). */
    boolean destroyKnown() {
        String[] aliases = {
                CryptoStore.CLASS_A_ALIAS,
                "border_privacy_aes",
                "border_privacy_hmac"
        };
        boolean allOk = true;
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            for (String alias : aliases) {
                try {
                    if (ks.containsAlias(alias)) {
                        ks.deleteEntry(alias);
                    }
                } catch (Exception e) {
                    allOk = false;
                }
            }
        } catch (Exception e) {
            allOk = false;
        }
        return allOk;
    }
}
