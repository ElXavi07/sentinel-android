package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Bundle;
import android.os.PowerManager;
import android.os.UserManager;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.util.Base64;

import com.borderprivacy.security.admin.SentinelAdminReceiver;
import com.borderprivacy.security.orchestration.LockdownOrchestrator;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Listens for a pre-configured SMS keyword. On match, silently deletes the message
 * and sends telemetry to the configured emergency reporting number.
 *
 * Keyword is stored as PBKDF2-SHA256 (100k iterations, 32-byte salt) in Device
 * Protected Storage. Comparison is constant-time via MessageDigest.isEqual().
 * Receiver requires BROADCAST_SMS so only the system telephony stack can deliver.
 */
public final class SmsCommandReceiver extends BroadcastReceiver {
    public static final String ACTION_MOCK_SMS_DURESS = "com.borderprivacy.security.action.MOCK_SMS_DURESS";
    public static final String EXTRA_MOCK_PAYLOAD = "mock_payload";

    static final String PREF_SMS_COMMAND_ENABLED = "sms_command_enabled";

    // Hashed-keyword storage (replaces plaintext sms_command_keyword)
    static final String PREF_SMS_KEYWORD_SALT = "sms_keyword_salt";
    static final String PREF_SMS_KEYWORD_HASH = "sms_keyword_hash";
    static final String PREF_EMERGENCY_REPORTING_NUMBER = "emergency_reporting_number";

    /** Legacy plaintext key -- kept only so configureKeyword() can purge it. */
    private static final String PREF_LEGACY_PLAINTEXT_KEYWORD = "sms_command_keyword";

    private static final int KDF_ITERATIONS = 100_000;
    private static final int KEY_BITS       = 256;
    private static final ScheduledExecutorService HEARTBEAT_EXECUTOR =
            Executors.newSingleThreadScheduledExecutor();
    private static ScheduledFuture<?> heartbeatTask;

    // Must be called off the main thread — PBKDF2 at 100k iterations takes ~150-300ms
    static void configureKeyword(Context context, String keyword) throws Exception {
        byte[] salt = new byte[32];
        new SecureRandom().nextBytes(salt);
        char[] keywordChars = keyword.trim().toCharArray();
        byte[] hash = null;
        try {
            hash = deriveHash(keywordChars, salt);
            // Write to Device Protected Storage so the keyword is readable in BFU (Direct Boot).
            dpsPrefs(context).edit()
                    .putString(PREF_SMS_KEYWORD_SALT, b64(salt))
                    .putString(PREF_SMS_KEYWORD_HASH, b64(hash))
                    .remove(PREF_LEGACY_PLAINTEXT_KEYWORD)
                    .apply();
        } finally {
            Arrays.fill(keywordChars, '\0');
            Arrays.fill(salt, (byte) 0);
            if (hash != null) Arrays.fill(hash, (byte) 0);
        }
    }

    static void configureReportingNumber(Context context, String number) {
        dpsPrefs(context).edit()
                .putString(PREF_EMERGENCY_REPORTING_NUMBER, number == null ? "" : number.trim())
                .apply();
    }

    static String reportingNumber(Context context) {
        return dpsPrefs(context).getString(PREF_EMERGENCY_REPORTING_NUMBER, "");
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
        if (intent != null && ACTION_MOCK_SMS_DURESS.equals(intent.getAction())) {
            handleMockDuress(context, intent);
            return;
        }

        // Acquire a partial WakeLock immediately so Doze cannot suspend us
        // before the SMS report is dispatched. Hard timeout: 15 seconds.
        PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        if (pm == null) return;
        PowerManager.WakeLock wl = pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK, "SentinelPrivacy:SmsReceiver");
        wl.acquire(15_000L);

        boolean reportDispatched = false;
        debugLog("onReceive fired -- action: "
                + (intent == null ? "null" : intent.getAction()));
        try {
            SharedPreferences prefs = dpsPrefs(context);

            boolean enabled = prefs.getBoolean(PREF_SMS_COMMAND_ENABLED, false);
            boolean hasSalt = prefs.contains(PREF_SMS_KEYWORD_SALT);
            boolean hasHash = prefs.contains(PREF_SMS_KEYWORD_HASH);
            debugLog("prefs loaded");

            if (!enabled) {
                debugLog("SKIP: feature disabled in prefs");
                return;
            }
            if (!hasSalt || !hasHash) {
                debugLog("SKIP: keyword not yet configured");
                return;
            }

            Bundle bundle = intent.getExtras();
            if (bundle == null) {
                debugLog("SKIP: null extras bundle");
                return;
            }

            Object[] pdus = (Object[]) bundle.get("pdus");
            if (pdus == null || pdus.length == 0) {
                debugLog("SKIP: no PDUs in bundle");
                return;
            }

            String format = bundle.getString("format");
            debugLog("PDU payload present");

            for (Object pdu : pdus) {
                SmsMessage msg = (format != null)
                        ? SmsMessage.createFromPdu((byte[]) pdu, format)
                        : SmsMessage.createFromPdu((byte[]) pdu);
                if (msg == null) {
                    debugLog("SKIP: SmsMessage.createFromPdu returned null");
                    continue;
                }

                String body   = msg.getMessageBody();
                String sender = msg.getOriginatingAddress();
                debugLog("SMS message received");

                if (body == null || body.trim().isEmpty()) {
                    debugLog("SKIP: empty body");
                    continue;
                }

                CommandParser.ParsedCommand command = new CommandParser().parse(body);
                String credentialCandidate = command.credentialCandidate == null || command.credentialCandidate.isEmpty()
                        ? body.trim()
                        : command.credentialCandidate;
                boolean match = matchesStoredHash(prefs, credentialCandidate);

                if (!match) continue;

                abortBroadcast();
                deleteSms(context, sender, body);
                reportDispatched = true;
                executeRemoteCommand(context, command, wl); // wl released inside thread
                new AuditLog(context).append("sms_command_received",
                        "Remote command triggered: " + command.command);
                break;
            }
        } catch (Exception e) {
            debugError("onReceive exception: " + e.getMessage(), e);
        } finally {
            // Release here if executeRemoteCommand was not dispatched; that path releases from its thread.
            if (!reportDispatched && wl.isHeld()) wl.release();
        }
    }

    private void handleMockDuress(Context context, Intent intent) {
        try {
            SharedPreferences prefs = dpsPrefs(context);
            String payload = intent.getStringExtra(EXTRA_MOCK_PAYLOAD);
            if (payload == null) payload = "";
            boolean configured = prefs.contains(PREF_SMS_KEYWORD_SALT) && prefs.contains(PREF_SMS_KEYWORD_HASH);
            boolean enabled = prefs.getBoolean(PREF_SMS_COMMAND_ENABLED, false);
            boolean match = configured && enabled && matchesStoredHash(prefs, payload.trim());
            new AuditLog(context).append(
                    "diagnostic_sms_duress",
                    "mock payload parsed configured=" + configured + " enabled=" + enabled + " match=" + match);
            android.util.Log.i("SentinelDiagnostics", "Mock SMS duress parsed");
        } catch (Exception e) {
            SentinelFailureReporter.report("Mock SMS duress failed: " + e.getMessage());
        }
    }

    private boolean matchesStoredHash(SharedPreferences prefs, String candidate) {
        try {
            byte[] salt       = Base64.decode(prefs.getString(PREF_SMS_KEYWORD_SALT, ""), Base64.NO_WRAP);
            byte[] storedHash = Base64.decode(prefs.getString(PREF_SMS_KEYWORD_HASH, ""), Base64.NO_WRAP);
            char[] candidateChars = candidate.toCharArray();
            byte[] candidateHash = null;
            try {
                candidateHash = deriveHash(candidateChars, salt);
                return MessageDigest.isEqual(storedHash, candidateHash);
            } finally {
                Arrays.fill(candidateChars, '\0');
                if (candidateHash != null) Arrays.fill(candidateHash, (byte) 0);
                Arrays.fill(salt, (byte) 0);
                Arrays.fill(storedHash, (byte) 0);
            }
        } catch (Exception e) {
            debugError("Credential check exception: " + e.getMessage(), e);
            return false;
        }
    }

    private static void debugLog(String message) {
        if (BuildConfig.DEBUG) {
            android.util.Log.d("SentinelSMS", message);
        }
    }

    private static void debugError(String message, Throwable error) {
        if (BuildConfig.DEBUG) {
            android.util.Log.e("SentinelSMS", message, error);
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

    private void executeRemoteCommand(Context context, CommandParser.ParsedCommand command, PowerManager.WakeLock wl) {
        new Thread(() -> {
            try {
                switch (command.command) {
                    case MAXIMUM_LOCK:
                        sendSentinelReport(context, "maximum_lock");
                        new LockdownOrchestrator(
                                context.getApplicationContext(),
                                com.borderprivacy.security.audit.AuditLog.Companion.getInstance(context.getApplicationContext())
                        ).executeAbsoluteLockdownBlocking();
                        break;
                    case MEDIUM_LOCK:
                        executeMediumLock(context);
                        sendSentinelReport(context, "medium_lock");
                        startHeartbeat(context);
                        break;
                    case COORDINATES:
                        sendTextToEmergencyNumber(context, new LocationReporter(context).getMapsUrl(), "coordinates");
                        break;
                    case TAKE_PICTURE:
                        handlePictureCommand(context, command.cameraFacing);
                        break;
                    default:
                        sendSentinelReport(context, "unknown_command");
                        break;
                }
            } catch (Exception e) {
                SentinelFailureReporter.report("SMS-triggered lockdown failed: " + e.getMessage());
            } finally {
                if (wl.isHeld()) wl.release();
            }
        }).start();
    }

    private static synchronized void startHeartbeat(Context context) {
        if (heartbeatTask != null && !heartbeatTask.isCancelled()) {
            heartbeatTask.cancel(false);
        }
        Context app = context.getApplicationContext();
        heartbeatTask = HEARTBEAT_EXECUTOR.scheduleAtFixedRate(
                () -> sendSentinelReport(app, "medium_lock_heartbeat"),
                0,
                5,
                TimeUnit.MINUTES);
        new AuditLog(app).append("sms_heartbeat_started", "5-minute emergency telemetry heartbeat enabled");
    }

    private static void executeMediumLock(Context context) {
        AuditLog log = new AuditLog(context);
        if (RootCommandExecutor.isDryRunActive) {
            log.append("LOCKDOWN_SIMULATED", "Medium lock: DPM airplane restriction and NetworkWatchdog");
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: Medium lock");
            return;
        }
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            ComponentName admin = new ComponentName(context, SentinelAdminReceiver.class);
            if (dpm != null && dpm.isDeviceOwnerApp(context.getPackageName())) {
                dpm.addUserRestriction(admin, UserManager.DISALLOW_AIRPLANE_MODE);
                log.append("medium_lock", "DISALLOW_AIRPLANE_MODE enforced");
            } else {
                log.append("medium_lock_dpm_skipped", "Device Owner unavailable");
            }
        } catch (Exception e) {
            SentinelFailureReporter.report("Medium lock DPM failed: " + e.getMessage());
        }
        try {
            new NetworkWatchdog(context).start();
            log.append("medium_lock", "NetworkWatchdog high-priority monitoring started");
        } catch (Exception e) {
            SentinelFailureReporter.report("Medium lock NetworkWatchdog failed: " + e.getMessage());
        }
    }

    private static void handlePictureCommand(Context context, String facing) {
        String detail = "Take picture " + (facing == null || facing.isEmpty() ? "unspecified" : facing);
        if (RootCommandExecutor.isDryRunActive) {
            new AuditLog(context).append("LOCKDOWN_SIMULATED", detail);
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: " + detail);
            return;
        }
        new AuditLog(context).append("camera_command_rejected", "Silent remote camera capture is not supported");
        sendTextToEmergencyNumber(
                context,
                "[SENTINEL_REPORT] State: camera_command_rejected, Loc: " +
                        new LocationReporter(context).getCoordinatePair() +
                        ", Connectivity: " + connectivityLabel(context),
                "camera_command_rejected");
    }

    private static void sendSentinelReport(Context context, String state) {
        String message = "[SENTINEL_REPORT] State: " + state
                + ", Loc: " + new LocationReporter(context).getCoordinatePair()
                + ", Connectivity: " + connectivityLabel(context);
        sendTextToEmergencyNumber(context, message, state);
    }

    private static void sendTextToEmergencyNumber(Context context, String message, String label) {
        String destination = reportingNumber(context);
        AuditLog log = new AuditLog(context);
        if (destination == null || destination.trim().isEmpty()) {
            log.append("sms_command_report_skipped", "No emergency reporting number configured for " + label);
            return;
        }
        if (RootCommandExecutor.isDryRunActive) {
            log.append("LOCKDOWN_SIMULATED", "SMS " + label + " dry-run dispatch suppressed");
            android.util.Log.w("SentinelRootDryRun", "LOCKDOWN_SIMULATED: SMS " + label);
            return;
        }
        SmsManager smsManager = SmsManager.getDefault();
        java.util.ArrayList<String> parts = smsManager.divideMessage(message);
        smsManager.sendMultipartTextMessage(destination, null, parts, null, null);
        log.append("sms_command_report_sent", label + " telemetry sent");
    }

    private static String connectivityLabel(Context context) {
        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "unknown";
            Network network = cm.getActiveNetwork();
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            if (caps == null) return "offline";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "vpn";
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ethernet";
        } catch (Exception ignored) {}
        return "unknown";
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
        if (airplane) sb.append(" Airplane Mode Locked.");
        return sb.toString();
    }

    private void deleteSms(Context context, String sender, String body) {
        new Thread(() -> {
            try {
                Uri uri = Uri.parse("content://sms/inbox");
                context.getContentResolver().delete(uri, "address=? AND body=?",
                        new String[]{sender, body});
            } catch (Exception ignored) {}
        }).start();
    }
}
