package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.os.PowerManager;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.util.Base64;


import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Listens for a pre-configured SMS keyword. On match, silently deletes the message
 * and replies with current GPS location + device status.
 *
 * Keyword is stored as PBKDF2-SHA256 (100k iterations, 32-byte salt) in Device
 * Protected Storage. Comparison is constant-time via MessageDigest.isEqual().
 * Receiver requires BROADCAST_SMS so only the system telephony stack can deliver.
 */
public final class SmsCommandReceiver extends BroadcastReceiver {

    static final String PREF_SMS_COMMAND_ENABLED = "sms_command_enabled";

    // Hashed-keyword storage (replaces plaintext sms_command_keyword)
    static final String PREF_SMS_KEYWORD_SALT = "sms_keyword_salt";
    static final String PREF_SMS_KEYWORD_HASH = "sms_keyword_hash";

    /** Legacy plaintext key -- kept only so configureKeyword() can purge it. */
    private static final String PREF_LEGACY_PLAINTEXT_KEYWORD = "sms_command_keyword";

    private static final int KDF_ITERATIONS = 100_000;
    private static final int KEY_BITS       = 256;

    // Must be called off the main thread — PBKDF2 at 100k iterations takes ~150-300ms
    static void configureKeyword(Context context, String keyword) throws Exception {
        byte[] salt = new byte[32];
        new SecureRandom().nextBytes(salt);
        byte[] hash = deriveHash(keyword.trim().toCharArray(), salt);
        // Write to Device Protected Storage so the keyword is readable in BFU (Direct Boot).
        dpsPrefs(context).edit()
                .putString(PREF_SMS_KEYWORD_SALT, b64(salt))
                .putString(PREF_SMS_KEYWORD_HASH, b64(hash))
                .putBoolean(PREF_SMS_COMMAND_ENABLED, true)
                .remove(PREF_LEGACY_PLAINTEXT_KEYWORD)
                .apply();
    }

    static boolean isConfigured(Context context) {
        SharedPreferences p = dpsPrefs(context);
        return p.contains(PREF_SMS_KEYWORD_SALT) && p.contains(PREF_SMS_KEYWORD_HASH);
    }

    static boolean isEnabled(Context context) {
        return dpsPrefs(context).getBoolean(PREF_SMS_COMMAND_ENABLED, false);
    }

    static void disable(Context context) {
        dpsPrefs(context).edit()
                .putBoolean(PREF_SMS_COMMAND_ENABLED, false)
                .apply();
    }

    // DPS prefs readable before first unlock (Direct Boot aware)
    private static SharedPreferences dpsPrefs(Context context) {
        return context.createDeviceProtectedStorageContext()
                .getSharedPreferences("sentinel_sms_dps", Context.MODE_PRIVATE);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        // Acquire a partial WakeLock immediately so Doze cannot suspend us
        // before the SMS report is dispatched. Hard timeout: 15 seconds.
        PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        PowerManager.WakeLock wl = pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK, "SentinelPrivacy:SmsReceiver");
        wl.acquire(15_000L);

        boolean reportDispatched = false;
        android.util.Log.d("SentinelSMS", "onReceive fired -- action: "
                + (intent == null ? "null" : intent.getAction()));
        try {
            SharedPreferences prefs = dpsPrefs(context);

            boolean enabled = prefs.getBoolean(PREF_SMS_COMMAND_ENABLED, false);
            boolean hasSalt = prefs.contains(PREF_SMS_KEYWORD_SALT);
            boolean hasHash = prefs.contains(PREF_SMS_KEYWORD_HASH);
            android.util.Log.d("SentinelSMS", "prefs -- enabled=" + enabled
                    + " hasSalt=" + hasSalt + " hasHash=" + hasHash);

            if (!enabled) {
                android.util.Log.d("SentinelSMS", "SKIP: feature disabled in prefs");
                return;
            }
            if (!hasSalt || !hasHash) {
                android.util.Log.d("SentinelSMS", "SKIP: keyword not yet configured");
                return;
            }

            Bundle bundle = intent.getExtras();
            if (bundle == null) {
                android.util.Log.d("SentinelSMS", "SKIP: null extras bundle");
                return;
            }

            Object[] pdus = (Object[]) bundle.get("pdus");
            if (pdus == null || pdus.length == 0) {
                android.util.Log.d("SentinelSMS", "SKIP: no PDUs in bundle");
                return;
            }

            String format = bundle.getString("format");
            android.util.Log.d("SentinelSMS", "PDU count=" + pdus.length + " format=" + format);

            for (Object pdu : pdus) {
                SmsMessage msg = (format != null)
                        ? SmsMessage.createFromPdu((byte[]) pdu, format)
                        : SmsMessage.createFromPdu((byte[]) pdu);
                if (msg == null) {
                    android.util.Log.d("SentinelSMS", "SKIP: SmsMessage.createFromPdu returned null");
                    continue;
                }

                String body   = msg.getMessageBody();
                String sender = msg.getOriginatingAddress();
                android.util.Log.d("SentinelSMS", "SMS received from=" + sender
                        + " bodyLen=" + (body == null ? "null" : String.valueOf(body.length())));

                if (body == null || body.trim().isEmpty()) {
                    android.util.Log.d("SentinelSMS", "SKIP: empty body");
                    continue;
                }

                android.util.Log.d("SentinelSMS", "Running PBKDF2 comparison...");
                boolean match = matchesStoredHash(prefs, body.trim());
                android.util.Log.d("SentinelSMS", "Hash comparison result: " + match);

                if (!match) continue;

                android.util.Log.d("SentinelSMS", "MATCH -- aborting broadcast, sending report to " + sender);
                abortBroadcast();
                deleteSms(context, sender, body);
                reportDispatched = true;
                sendReport(context, sender, wl); // wl released inside thread
                new AuditLog(context).append("sms_command_received",
                        "Remote command triggered; report sent to " + sender);
                break;
            }
        } catch (Exception e) {
            android.util.Log.e("SentinelSMS", "onReceive exception: " + e.getMessage(), e);
        } finally {
            // Only release here if sendReport was never called (it releases from its thread)
            if (!reportDispatched && wl.isHeld()) wl.release();
        }
    }

    private boolean matchesStoredHash(SharedPreferences prefs, String candidate) {
        try {
            byte[] salt       = Base64.decode(prefs.getString(PREF_SMS_KEYWORD_SALT, ""), Base64.NO_WRAP);
            byte[] storedHash = Base64.decode(prefs.getString(PREF_SMS_KEYWORD_HASH, ""), Base64.NO_WRAP);
            android.util.Log.d("SentinelSMS", "matchesStoredHash -- saltLen=" + salt.length
                    + " hashLen=" + storedHash.length + " candidateLen=" + candidate.length());
            byte[] candidateHash = deriveHash(candidate.toCharArray(), salt);
            boolean eq = MessageDigest.isEqual(storedHash, candidateHash);
            android.util.Log.d("SentinelSMS", "matchesStoredHash -- equal=" + eq);
            return eq;
        } catch (Exception e) {
            android.util.Log.e("SentinelSMS", "matchesStoredHash exception: " + e.getMessage(), e);
            return false;
        }
    }

    private static byte[] deriveHash(char[] keyword, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(keyword, salt, KDF_ITERATIONS, KEY_BITS);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
    }

    private static String b64(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.NO_WRAP);
    }

    private void sendReport(Context context, String replyTo, PowerManager.WakeLock wl) {
        if (replyTo == null || replyTo.isEmpty()) {
            if (wl.isHeld()) wl.release();
            return;
        }
        new Thread(() -> {
            try {
                String location = new LocationReporter(context).getLocationSms();
                String status   = buildStatus(context);

                String msg = "Emergency Location Alert:\n"
                        + location + "\n"
                        + status;

                SmsManager smsManager = SmsManager.getDefault();
                java.util.ArrayList<String> parts = smsManager.divideMessage(msg);
                smsManager.sendMultipartTextMessage(replyTo, null, parts, null, null);
            } catch (Exception ignored) {
            } finally {
                if (wl.isHeld()) wl.release();
            }
        }).start();
    }

    /** Builds a single human-readable status line from SharedPreferences state. */
    private static String buildStatus(Context context) {
        SharedPreferences p = context.getSharedPreferences(
                AuditMonitorService.PREFS, Context.MODE_PRIVATE);
        boolean lockdown = p.getBoolean(LockdownManager.PREF_LOCKDOWN_ACTIVE, false);
        boolean usbBlock = p.getBoolean(AuditMonitorService.PREF_AUTO_BLOCK_USB_DATA, false);
        boolean airplane = p.getBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false);

        StringBuilder sb = new StringBuilder("Device Status: ");
        if (lockdown) {
            sb.append("Lockdown Active.");
        } else {
            sb.append("Normal.");
        }
        if (usbBlock) sb.append(" USB Disabled.");
        if (airplane) sb.append(" Airplan