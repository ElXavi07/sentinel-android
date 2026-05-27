package com.borderprivacy.security;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

final class UnexpectedRebootNotification {
    private static final String CHANNEL_ID = "privacy_lock_reboot_alert";
    private static final int NOTIF_ID = 9001;

    static void show(Context context, int rebootCount) {
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "Reboot Alerts",
                    NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("Alerts when an unexpected reboot is detected");
            manager.createNotificationChannel(channel);
        }
        Intent openApp = new Intent(context, MainActivity.class);
        openApp.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pendingIntent = PendingIntent.getActivity(
                context,
                0,
                openApp,
                Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        String body = rebootCount > 1
                ? "Unexpected reboot count: " + rebootCount + ". USB and ADB have been locked."
                : "Unexpected reboot detected. USB and ADB have been locked. Open Sentinel Privacy to review.";
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(context, CHANNEL_ID)
                : new Notification.Builder(context);
        Notification notification = builder
                .setSmallIcon(com.borderprivacy.security.R.drawable.ic_notification)
                .setContentTitle("Unexpected Reboot Detected")
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(pendingIntent)
                .setOngoing(true)
                .setAutoCancel(false)
                .build();
        manager.notify(NOTIF_ID, notification);
    }

    static void dismiss(Context context) {
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.cancel(NOTIF_ID);
        }
    }
}
