package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Receives the AlarmManager PendingIntent fired by {@link NetworkWatchdog}
 * after the 5-minute dead-man countdown expires.
 *
 * Registered in AndroidManifest.xml with the custom action
 * {@code com.borderprivacy.security.LOCKDOWN_ALARM}.
 */
public final class LockdownAlarmReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !NetworkWatchdog.ACTION_LOCKDOWN_ALARM.equals(intent.getAction())) {
            return;
        }
        if (!context.getApplicationContext()
                .getSharedPreferences(AuditMonitorService.PREFS, Context.MODE_PRIVATE)
                .getBoolean("watchdog_receiver_enabled", true)) {
            new AuditLog(context).append("network_watchdog",
                    "Network absent alarm ignored because watchdog receiver is disabled.");
            return;
        }

        android.util.Log.w("LockdownAlarm", "Dead-man alarm fired; triggering lockdown.");
        new AuditLog(context).append("network_watchdog",
                "Network absent for 5 min; dead-man alarm fired; lockdown triggered.");

        // LockdownManager runs root shell commands; keep it off the receiver main thread.
        new Thread(() -> new LockdownManager(context.getApplicationContext()).activate())
                .start();
    }
}
