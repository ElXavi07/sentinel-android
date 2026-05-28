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
import android.media.AudioManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.view.KeyEvent;
import com.borderprivacy.security.orchestration.LockdownOrchestrator;

/**
 * Foreground service that monitors volume button presses.
 * When BOTH volume up + volume down are held simultaneously for 3 seconds,
 * triggers lockdown (same as tapping the red lockdown button).
 *
 * Detection strategy: intercept VOLUME_CHANGED_ACTION broadcasts.
 * Both volume up AND down being pressed simultaneously causes rapid
 * alternating changes, which we detect via a hold timer on both directions.
 *
 * For reliable detection on rooted devices we use AudioManager + Handler polling
 * to check if volume is being held in both directions within the same 3s window.
 *
 * Enabled via pref: "volume_duress_enabled" in "border_privacy".
 */
public final class VolumeButtonDuressService extends Service {
    public static final String ACTION_MOCK_VOLUME_CADENCE = "com.borderprivacy.security.action.MOCK_VOLUME_CADENCE";

    // Hidden AudioManager constants — not in public SDK, use string literals
    private static final String VOLUME_CHANGED_ACTION           = "android.media.VOLUME_CHANGED_ACTION";
    private static final String EXTRA_VOLUME_CHANGE_STREAM_TYPE = "android.media.EXTRA_VOLUME_CHANGE_STREAM_TYPE";

    static final String PREF_VOLUME_DURESS_ENABLED = "volume_duress_enabled";
    private static final String CHANNEL_ID = "sentinel_volume_duress";
    private static final int NOTIF_ID = 3002;
    private static final long HOLD_THRESHOLD_MS = 3000L;
    private static final long POLL_INTERVAL_MS  = 100L;

    private Handler handler;
    private Runnable pollRunnable;
    private AudioManager audioManager;
    private AuditLog auditLog;

    // Track volume direction changes within window
    private long volUpPressedMs   = 0;
    private long volDownPressedMs = 0;
    private int  lastVolUp   = -1;
    private int  lastVolDown = -1;
    private boolean triggered = false;

    private final BroadcastReceiver volumeReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!VOLUME_CHANGED_ACTION.equals(intent.getAction())) return;
            int streamType = intent.getIntExtra(EXTRA_VOLUME_CHANGE_STREAM_TYPE, -1);
            int direction  = intent.getIntExtra("android.media.EXTRA_VOLUME_STREAM_DIRECTION", 0);

            if (streamType == AudioManager.STREAM_RING || streamType == AudioManager.STREAM_MUSIC) {
                long now = System.currentTimeMillis();
                if (direction < 0) {
                    volDownPressedMs = now;
                } else if (direction > 0) {
                    volUpPressedMs = now;
                }
                checkHold();
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        audioManager = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
        auditLog     = new AuditLog(this);
        handler      = new Handler(Looper.getMainLooper());

        startForeground(NOTIF_ID, buildNotification());

        IntentFilter filter = new IntentFilter(VOLUME_CHANGED_ACTION);
        registerReceiver(volumeReceiver, filter);

        // Polling fallback: every 100ms verify if both presses are within the hold window
        pollRunnable = new Runnable() {
            @Override
            public void run() {
                checkHold();
                handler.postDelayed(this, POLL_INTERVAL_MS);
            }
        };
        handler.post(pollRunnable);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_MOCK_VOLUME_CADENCE.equals(intent.getAction())) {
            simulateVolumeCadence();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        handler.removeCallbacks(pollRunnable);
        try { unregisterReceiver(volumeReceiver); } catch (Exception ignored) {}
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    private void checkHold() {
        if (triggered) return;
        if (volUpPressedMs == 0 || volDownPressedMs == 0) return;

        long now = System.currentTimeMillis();
        long upAge   = now - volUpPressedMs;
        long downAge = now - volDownPressedMs;

        // Both pressed within 3s window AND both within 5s of now (still "held")
        boolean bothActive = upAge <= HOLD_THRESHOLD_MS && downAge <= HOLD_THRESHOLD_MS;
        // Both presses started within ~1s of each other
        boolean simultaneous = Math.abs(volUpPressedMs - volDownPressedMs) < 1500L;
        // At least HOLD_THRESHOLD_MS has elapsed since the first of the two
        long firstPress = Math.min(volUpPressedMs, volDownPressedMs);
        boolean heldLongEnough = (now - firstPress) >= HOLD_THRESHOLD_MS;

        if (bothActive && simultaneous && heldLongEnough) {
            triggered = true;
            volUpPressedMs   = 0;
            volDownPressedMs = 0;
            triggerDuress();
        }
    }

    private void triggerDuress() {
        auditLog.append("volume_duress_triggered", "Both volume buttons held 3s — lockdown activated");
        if (RootCommandExecutor.isDryRunActive) {
            auditLog.append("diagnostic_volume_cadence", "Dry-run volume cadence reached trigger threshold; lockdown bypassed");
            android.util.Log.i("SentinelDiagnostics", "Mock volume cadence reached trigger threshold");
            return;
        }
        new Thread(() -> new LockdownOrchestrator(
                getApplicationContext(),
                com.borderprivacy.security.audit.AuditLog.Companion.getInstance(getApplicationContext())
        ).executeAbsoluteLockdownBlocking()).start();
        // Reset after short delay so it can be triggered again
        handler.postDelayed(() -> triggered = false, 10_000L);
    }

    private void simulateVolumeCadence() {
        long now = System.currentTimeMillis();
        volUpPressedMs = now - HOLD_THRESHOLD_MS - 50L;
        volDownPressedMs = now - HOLD_THRESHOLD_MS;
        auditLog.append("diagnostic_volume_cadence", "Mock volume cadence injected");
        checkHold();
    }

    private Notification buildNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Privacy monitor", NotificationManager.IMPORTANCE_MIN);
            ch.setShowBadge(false);
            ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).createNotificationChannel(ch);
        }
        Notification.Builder builder = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(android.R.drawable.ic_lock_silent_mode)
                .setContentTitle("Privacy")
                .setContentText("Active")
                .setPriority(Notification.PRIORITY_MIN)
                .build();
    }
}
