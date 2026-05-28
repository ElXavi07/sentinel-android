package com.borderprivacy.security;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;

/**
 * Dead-Man Switch — monitors network connectivity using AlarmManager so that
 * the 5-minute countdown survives Doze mode.
 *
 * When the network drops:
 *   scheduleAlarm() fires AlarmManager.setExactAndAllowWhileIdle() 5 min out.
 * When the network returns before the alarm fires:
 *   cancelAlarm() cancels the PendingIntent.
 * When the alarm fires:
 *   LockdownAlarmReceiver.onReceive() triggers LockdownManager.activate().
 *
 * Usage: new NetworkWatchdog(context).start() / .stop()
 * Requires ACCESS_NETWORK_STATE (declared in manifest).
 * Requires SCHEDULE_EXACT_ALARM on API 31+ (declared in manifest).
 */
final class NetworkWatchdog {

    static final String ACTION_LOCKDOWN_ALARM =
            "com.borderprivacy.security.LOCKDOWN_ALARM";

    private static final long COUNTDOWN_MS    = 5 * 60 * 1000L; // 5 minutes
    private static final int  ALARM_REQUEST   = 7741;
    private static final String TAG           = "NetWatchdog";
    private static NetworkWatchdog persistentInstance;

    private final Context context;
    private final ConnectivityManager cm;

    private ConnectivityManager.NetworkCallback callback;
    private volatile boolean watching = false;

    NetworkWatchdog(Context context) {
        this.context = context.getApplicationContext();
        this.cm = (ConnectivityManager) this.context.getSystemService(Context.CONNECTIVITY_SERVICE);
    }

    static synchronized void startPersistent(Context context) {
        if (persistentInstance == null) {
            persistentInstance = new NetworkWatchdog(context.getApplicationContext());
        }
        persistentInstance.start();
    }

    static synchronized void stopPersistent(Context context) {
        if (persistentInstance != null) {
            persistentInstance.stop();
            persistentInstance = null;
        } else {
            new NetworkWatchdog(context.getApplicationContext()).cancelAlarm();
        }
    }

    /** Start monitoring. No-op if already running. */
    void start() {
        if (watching || cm == null) return;
        watching = true;

        callback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                android.util.Log.d(TAG, "Network restored — cancelling alarm.");
                cancelAlarm();
            }

            @Override
            public void onLost(Network network) {
                android.util.Log.w(TAG, "Network lost — scheduling lockdown alarm in "
                        + (COUNTDOWN_MS / 60_000) + " min.");
                scheduleAlarm();
            }
        };

        NetworkRequest req = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build();
        cm.registerNetworkCallback(req, callback);
        android.util.Log.d(TAG, "Started.");
    }

    /** Stop monitoring and cancel any pending alarm. */
    void stop() {
        if (!watching) return;
        watching = false;
        cancelAlarm();
        if (cm != null && callback != null) {
            try { cm.unregisterNetworkCallback(callback); } catch (Exception ignored) {}
        }
        callback = null;
        android.util.Log.d(TAG, "Stopped.");
    }

    // ── AlarmManager helpers ──────────────────────────────────────────────────

    private void scheduleAlarm() {
        AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
        if (am == null) return;

        // On API 31+, check we can schedule exact alarms (auto-granted for priv-apps).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !am.canScheduleExactAlarms()) {
            android.util.Log.w(TAG, "canScheduleExactAlarms() = false; falling back to inexact.");
            am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP,
                    System.currentTimeMillis() + COUNTDOWN_MS, buildPendingIntent());
            return;
        }

        am.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP,
                System.currentTimeMillis() + COUNTDOWN_MS, buildPendingIntent());
    }

    private void cancelAlarm() {
        AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
        if (am == null) return;
        am.cancel(buildPendingIntent());
    }

    private PendingIntent buildPendingIntent() {
        Intent i = new Intent(ACTION_LOCKDOWN_ALARM)
                .setPackage(context.getPackageName());
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        return PendingIntent.getBroadcast(context, ALARM_REQUEST, i, flags);
    }
}
