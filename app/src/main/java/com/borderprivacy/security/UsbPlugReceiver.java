package com.borderprivacy.security;

import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Zero-Trust USB — kills USB data the instant a cable is inserted while the
 * screen is locked.
 *
 * Listens for two complementary signals:
 *  • Intent.ACTION_POWER_CONNECTED  ("android.intent.action.ACTION_POWER_CONNECTED")
 *    — exempt from background broadcast restrictions; fires for any power source.
 *  • "android.hardware.usb.action.USB_STATE"
 *    — protected broadcast (system only); carries USB_CONNECTED extra; fires
 *      specifically on USB attach/detach so we skip wireless charger events.
 *
 * On receiving either, checks KeyguardManager.isDeviceLocked(). If locked,
 * runs the three-command root batch to shut down USB data immediately.
 */
public final class UsbPlugReceiver extends BroadcastReceiver {

    private static final String USB_STATE_ACTION = "android.hardware.usb.action.USB_STATE";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (action == null) return;

        // Determine whether this event represents a USB/power connection
        boolean connected;
        if (Intent.ACTION_POWER_CONNECTED.equals(action)) {
            connected = true; // USB kill commands are no-ops if no cable is actually present
        } else if (USB_STATE_ACTION.equals(action)) {
            connected = intent.getBooleanExtra("connected", false);
        } else {
            return;
        }

        if (!connected) return;

        // Zero-Trust: only block if the device is currently locked
        KeyguardManager km = (KeyguardManager)
                context.getSystemService(Context.KEYGUARD_SERVICE);
        if (km == null || !km.isDeviceLocked()) return;

        new AuditLog(context).append("usb_zero_trust",
                "Cable connected while device locked — killing USB data.");

        new Thread(() -> ReceiverRootCommands.batch(context, "usb zero trust", new String[]{
                "setprop sys.usb.config none",
                "setprop persist.sys.usb.config none",
                "svc usb setFunctions none"
        })).start();
    }
}
