package com.borderprivacy.security;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.IBinder;
import android.provider.Settings;
import android.os.Handler;
import android.os.Looper;

public final class AuditMonitorService extends Service {
    private static final String CHANNEL_ID = "border_privacy_audit";
    private static final String ACTION_USB_STATE = "android.hardware.usb.action.USB_STATE";
    static final String PREFS = "border_privacy";
    static final String PREF_AUTO_BLOCK_USB_DATA = "auto_block_usb_data";
    static final String PREF_INSTANT_USB_LOCK = "instant_usb_lock_enabled";
    static final String PREF_LOCK_AIRPLANE_MODE = "lock_airplane_mode";
    static final String PREF_LOCKED_AIRPLANE_MODE_STATE = "locked_airplane_mode_state";
    static final String PREF_FORCE_NETWORK_RADIOS_OFF = "force_wifi_cellular_off";
    private static final long RADIO_ENFORCEMENT_INTERVAL_MS = 5 * 60 * 1000L;
    private AuditLog auditLog;
    private RadioAndUsbHardeningManager radioUsbHardeningManager;
    private BootStateTracker bootStateTracker;
    private ClipboardGuard clipboardGuard;
    private boolean receiverRegistered;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable lightweightCheck = new Runnable() {
        @Override
        public void run() {
            runLightweightSurveillanceCheck();
            handler.postDelayed(this, 15 * 60 * 1000L);
        }
    };
    private final Runnable radioEnforcementCheck = new Runnable() {
        @Override
        public void run() {
            if (radioProtectionEnabled()) {
                new Thread(() -> radioUsbHardeningManager.enforceAirplaneLockAndNetworkRadiosOff("watchdog", lockedAirplaneModeState(), forceNetworkRadiosOff())).start();
                handler.postDelayed(this, RADIO_ENFORCEMENT_INTERVAL_MS);
            }
        }
    };
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction() == null ? "unknown" : intent.getAction();
            if (Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)) {
                boolean enabled = intent.getBooleanExtra("state", false);
                auditLog.append("airplane_mode", "enabled=" + enabled);
                if (airplaneModeLocked() && enabled != lockedAirplaneModeState()) {
                    new Thread(() -> radioUsbHardeningManager.enforceAirplaneLockAndNetworkRadiosOff("airplane mode toggle blocked", lockedAirplaneModeState(), forceNetworkRadiosOff())).start();
                    notifyEvent("Airplane mode locked", "Sentinel Privacy restored the protected airplane mode state.");
                }
            } else if (("android.net.wifi.WIFI_STATE_CHANGED".equals(action) || "android.net.conn.CONNECTIVITY_CHANGE".equals(action)) && forceNetworkRadiosOff()) {
                new Thread(() -> radioUsbHardeningManager.enforceAirplaneLockAndNetworkRadiosOff(action, lockedAirplaneModeState(), true)).start();
            } else if (ACTION_USB_STATE.equals(action)) {
                String detail = intent.getExtras() == null ? "changed" : intent.getExtras().toString();
                auditLog.append("usb_state", detail);
                maybeBlockUsbData(intent, detail);
            } else if (Intent.ACTION_USER_PRESENT.equals(action)) {
                bootStateTracker.recordUserPresent();
                auditLog.append("user_present", "Device unlocked after keyguard");
                auditLog.append("USB_UNLOCKED_ON_USER_PRESENT", "User present; USB/ADB remains disabled until manually re-enabled");
            } else if (Intent.ACTION_SCREEN_OFF.equals(action)) {
                auditLog.append("screen_off", "Screen locked/off");
                if (instantUsbLockEnabled()) {
                    new Thread(() -> radioUsbHardeningManager.instantUsbScreenOffLock("Screen off broadcast received")).start();
                    notifyEvent("USB data locked", "USB data locked - screen off.");
                }
            } else {
                auditLog.append("system_event", action);
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        auditLog = new AuditLog(this);
        radioUsbHardeningManager = new RadioAndUsbHardeningManager(this);
        bootStateTracker = new BootStateTracker(this);
        clipboardGuard = new ClipboardGuard(this);
        createChannel();
        auditLog.append("monitor_started", "airplane=" + Settings.Global.getInt(getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);
        filter.addAction(ACTION_USB_STATE);
        filter.addAction(Intent.ACTION_USER_PRESENT);
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        filter.addAction("android.net.wifi.WIFI_STATE_CHANGED");
        filter.addAction("android.net.conn.CONNECTIVITY_CHANGE");
        if (!receiverRegistered) {
            registerReceiver(receiver, filter);
            receiverRegistered = true;
            // Enable clipboard guard only once — not on every onStartCommand restart
            if (getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(ClipboardGuard.PREF_ENABLED, true)) {
                clipboardGuard.enable();
            }
        }
        startForeground(7, notification());
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean("audit_monitor_running", true).apply();
        handler.removeCallbacks(lightweightCheck);
        handler.post(lightweightCheck);
        handler.removeCallbacks(radioEnforcementCheck);
        if (radioProtectionEnabled()) {
            handler.post(radioEnforcementCheck);
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        auditLog.append("monitor_stopped", "Foreground audit service stopped");
        if (receiverRegistered) {
            unregisterReceiver(receiver);
            receiverRegistered = false;
        }
        handler.removeCallbacks(lightweightCheck);
        handler.removeCallbacks(radioEnforcementCheck);
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean("audit_monitor_running", false).apply();
        if (clipboardGuard != null) {
            clipboardGuard.disable();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "Sentinel Privacy Audit", NotificationManager.IMPORTANCE_LOW);
            NotificationManager manager = getSystemService(NotificationManager.class);
            manager.createNotificationChannel(channel);
        }
    }

    private Notification notification() {
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(com.borderprivacy.security.R.drawable.ic_notification)
                .setContentTitle("Sentinel Privacy active")
                .setContentText("Device protection monitor is running.")
                .setOngoing(true)
                .build();
    }

    private void notifyEvent(String title, String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        manager.notify(8, notification(title, text));
    }

    private Notification notification(String title, String text) {
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(com.borderprivacy.security.R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText(text)
                .build();
    }

    private void maybeBlockUsbData(Intent intent, String detail) {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        if (!prefs.getBoolean(PREF_AUTO_BLOCK_USB_DATA, true)) {
            return;
        }
        if (!hasUsbDataFunction(intent, detail)) {
            return;
        }
        new Thread(() -> radioUsbHardeningManager.blockUsbDataNow("USB data function detected: " + detail)).start();
    }

    private boolean hasUsbDataFunction(Intent intent, String detail) {
        String lower = detail.toLowerCase(java.util.Locale.US);
        String[] dataFunctions = {"adb", "mtp", "ptp", "midi", "rndis", "accessory", "audio_source", "ncm"};
        for (String function : dataFunctions) {
            if (intent.getBooleanExtra(function, false) || lower.contains(function + "=true")) {
                return true;
            }
        }
        return false;
    }

    private boolean instantUsbLockEnabled() {
        return getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_INSTANT_USB_LOCK, true);
    }

    private boolean radioProtectionEnabled() {
        return airplaneModeLocked() || forceNetworkRadiosOff();
    }

    private boolean airplaneModeLocked() {
        return getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_LOCK_AIRPLANE_MODE, false);
    }

    private boolean lockedAirplaneModeState() {
        return getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_LOCKED_AIRPLANE_MODE_STATE, false);
    }

    private boolean forceNetworkRadiosOff() {
        return getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_FORCE_NETWORK_RADIOS_OFF, false);
    }

    private void runLightweightSurveillanceCheck() {
        new Thread(() -> {
            boolean detected = false;
            TapDetectionResult network = new NetworkTapDetector(this).lightweightScan();
            TapDetectionResult physical = new PhysicalAccessDetector(this).lightweightScan();
            TapDetectionResult wifi = new WifiThreatDetector(this).scan();
            try {
                if (!network.findings.isEmpty()) {
                    auditLog.append("surveillance_indicator", network.toJson().toString());
                    detected = true;
                }
                if (!physical.findings.isEmpty()) {
                    auditLog.append("surveillance_indicator", physical.toJson().toString());
                    detected = true;
                }
                if (!wifi.findings.isEmpty()) {
                    auditLog.append("wifi_indicator", wifi.toJson().toString());
                    detected = true;
                }
            } catch (Exception ignored) {
            }
            if (detected) {
                notifyEvent("Sentinel Privacy", "Surveillance indicator detected. Open the app to review.");
            }
        }).start();
    }
}
