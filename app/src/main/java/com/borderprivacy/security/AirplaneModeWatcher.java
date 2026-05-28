package com.borderprivacy.security;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

/**
 * Listens for {@code android.intent.action.AIRPLANE_MODE}.
 *
 * If airplane mode is switched ON while lockdown is active (i.e. the app
 * has locked airplane mode to OFF), instantly snap it back off via a root
 * shell batch. This prevents an attacker from cutting the phone's radio
 * connection through the Quick Settings panel.
 *
 * Note: on API 26+ this broadcast is not delivered to manifest-registered
 * receivers in the background unless the app is installed as a privileged
 * system app (priv-app via Magisk module). It is also safe to register this
 * receiver dynamically from AuditMonitorService for non-privileged installs.
 */
public final class AirplaneModeWatcher extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        if (!"android.intent.action.AIRPLANE_MODE".equals(intent.getAction())) return;

        // Only react when airplane mode was turned ON
        boolean airplaneOn = intent.getBooleanExtra("state", false);
        if (!airplaneOn) return;

        SharedPreferences prefs = context.getSharedPreferences(
                AuditMonitorService.PREFS, Context.MODE_PRIVATE);

        boolean lockdownActive  = prefs.getBoolean(LockdownManager.PREF_LOCKDOWN_ACTIVE, false);
        boolean airplaneLocked  = prefs.getBoolean(AuditMonitorService.PREF_LOCK_AIRPLANE_MODE, false);
        // PREF_LOCKED_AIRPLANE_MODE_STATE = true means locked ON, false means locked OFF
        boolean lockedToOff     = !prefs.getBoolean(
                AuditMonitorService.PREF_LOCKED_AIRPLANE_MODE_STATE, true);

        if ((lockdownActive || airplaneLocked) && lockedToOff) {
            android.util.Log.w("AirplaneWatcher",
                    "Airplane mode enabled while locked OFF — snapping back.");
            new AuditLog(context).append("airplane_snapback",
                    "Airplane mode turned ON while locked to OFF; reverting.");

            new Thread(() -> ReceiverRootCommands.batch(context, "airplane snapback", new String[]{
                    "settings put global airplane_mode_on 0",
                    "cmd connectivity airplane-mode disable",
                    "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false"
            })).start();
        }
    }
}
