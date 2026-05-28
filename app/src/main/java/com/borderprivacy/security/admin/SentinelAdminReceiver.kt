package com.borderprivacy.security.admin

import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import com.borderprivacy.security.AdministrativeRestrictionManager
import com.borderprivacy.security.audit.AuditEvent
import com.borderprivacy.security.audit.AuditLog

class SentinelAdminReceiver : DeviceAdminReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_SHUTDOWN ||
            intent.action == "android.intent.action.QUICKBOOT_POWEROFF"
        ) {
            AdministrativeRestrictionManager(context).requestShutdownCredentialPrompt()
        }
        super.onReceive(context, intent)
    }

    override fun onEnabled(context: Context, intent: Intent) {
        AuditLog.getInstance(context).write(
            AuditEvent.info("device_admin", "Sentinel Device Owner enabled")
        )
    }

    override fun onDisabled(context: Context, intent: Intent) {
        AuditLog.getInstance(context).write(
            AuditEvent.critical("device_admin", "Sentinel Device Owner disabled")
        )
    }

    companion object {
        fun component(context: Context): ComponentName =
            ComponentName(context, SentinelAdminReceiver::class.java)
    }
}
