package com.borderprivacy.security;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.UserHandle;

public final class BorderDeviceAdminReceiver extends DeviceAdminReceiver {
    @Override
    public void onEnabled(Context context, Intent intent) {
        new AuditLog(context).append("device_admin_enabled", "Device admin privileges were enabled");
    }

    @Override
    public void onDisabled(Context context, Intent intent) {
        new AuditLog(context).append("device_admin_disabled", "Device admin privileges were removed");
    }

    @Override
    public void onPasswordChanged(Context context, Intent intent, UserHandle user) {
        new AuditLog(context).append("device_password_changed", "Device lock credential changed");
    }

    @Override
    public void onPasswordFailed(Context context, Intent intent, UserHandle user) {
        new AuditLog(context).append("device_password_failed", "Failed device unlock attempt");
    }
}
